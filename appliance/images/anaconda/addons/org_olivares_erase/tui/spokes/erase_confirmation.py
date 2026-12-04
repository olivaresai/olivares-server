# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The installer's erase confirmation (text installer): a mandatory spoke of the Installation Summary that names each
disk the chosen storage plan erases, with its model, size, partitions and installed systems, and completes only once
the person types that disk's name. Nothing is written to a disk before «Begin installation», and the summary does not
begin while this spoke is incomplete, so no disk is erased without that answer. A plan that erases nothing completes it
by itself; a changed plan asks again. An unattended install whose kickstart itself clears disks (clearpart --all,
--linux or --drives) asked for it, so it is not asked again.

Anaconda loads it from the medium's product.img (/usr/share/anaconda/addons, appliance/images/anaconda/product_img.py);
what the plan erases is plan.py's, which the appliance tests run."""
import importlib.util
import os

from blivet.size import Size
from simpleline.render.screen import InputState
from simpleline.render.widgets import TextWidget

from pyanaconda.anaconda_loggers import get_module_logger
from pyanaconda.core.configuration.anaconda import conf
from pyanaconda.core.constants import (
    CLEAR_PARTITIONS_DEFAULT,
    CLEAR_PARTITIONS_NONE,
    THREAD_STORAGE,
    THREAD_STORAGE_WATCHER,
)
from pyanaconda.core.i18n import N_, _
from pyanaconda.core.threads import thread_manager
from pyanaconda.flags import flags
from pyanaconda.modules.common.constants.objects import DEVICE_TREE, DISK_INITIALIZATION
from pyanaconda.modules.common.constants.services import STORAGE
from pyanaconda.modules.common.structures.storage import DeviceActionData, DeviceData, OSData
from pyanaconda.ui.categories.system import SystemCategory
from pyanaconda.ui.tui.spokes import NormalTUISpoke

__all__ = ["EraseConfirmationSpoke"]

log = get_module_logger(__name__)

# plan.py by its path: Anaconda imports this module by its file when the add-on's package is not on sys.path.
_PLAN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "plan.py")
_spec = importlib.util.spec_from_file_location("org_olivares_erase_plan", _PLAN)
plan_lib = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(plan_lib)


class EraseConfirmationSpoke(NormalTUISpoke):
    """Erase confirmation: the disks the storage plan erases, confirmed by name."""
    category = SystemCategory

    @staticmethod
    def get_screen_id():
        """Return a unique id of this UI screen."""
        return "olivares-erase-confirmation"

    @classmethod
    def should_run(cls, environment, data):
        """Not on a directory installation, which has no disk."""
        if not NormalTUISpoke.should_run(environment, data):
            return False
        return not conf.target.is_directory

    def __init__(self, data, storage, payload):
        super().__init__(data, storage, payload)
        self.title = N_("Erase confirmation")
        self._confirmed = None
        self._seeded = False
        self._note = ""

    def initialize(self):
        NormalTUISpoke.initialize(self)
        self.initialize_start()
        # Read before the person changes anything: what the kickstart itself asked for.
        try:
            mode = STORAGE.get_proxy(DISK_INITIALIZATION).InitializationMode
            self._seeded = bool(flags.automatedInstall) and mode not in (CLEAR_PARTITIONS_NONE, CLEAR_PARTITIONS_DEFAULT)
        except Exception:  # pylint: disable=broad-except
            log.exception("erase confirmation: the kickstart's initialization mode could not be read")
            self._seeded = False
        self.initialize_done()

    def _plan(self):
        """What the applied storage plan erases ({} for nothing), or None while it is being made or cannot be read."""
        if thread_manager.get(THREAD_STORAGE) or thread_manager.get(THREAD_STORAGE_WATCHER):
            return None
        try:
            tree = STORAGE.get_proxy(DEVICE_TREE)
            actions = [{"type": a.action_type, "object": a.object_type, "what": a.object_description,
                        "name": a.device_name, "mount": a.attrs.get("mount-point", "")}
                       for a in DeviceActionData.from_structure_list(tree.GetActions())]
            plan = plan_lib.erased(actions, tree.GetDisks())
            if plan:
                log.info("erase confirmation: the plan erases %s (destroy actions: %s)", plan,
                         [a for a in actions if a["type"] == "destroy"])
            return plan
        except Exception:  # pylint: disable=broad-except
            log.exception("erase confirmation: the storage plan could not be read")
            return None

    def _disks_and_systems(self, plan):
        tree = STORAGE.get_proxy(DEVICE_TREE)
        disks = {}
        for name in plan:
            if not name:
                continue
            try:
                data = DeviceData.from_structure(tree.GetDeviceData(name))
                disks[name] = {"model": data.description, "size": str(Size(data.size))}
            except Exception:  # pylint: disable=broad-except
                disks[name] = {}
        try:
            systems = [(s.os_name, list(s.devices)) for s in OSData.from_structure_list(tree.GetExistingSystems())]
        except Exception:  # pylint: disable=broad-except
            systems = []
        return disks, systems

    @property
    def mandatory(self):
        return True

    @property
    def completed(self):
        plan = self._plan()
        if plan is None:
            return False
        return not plan or self._seeded or self._confirmed == plan_lib.digest(plan)

    @property
    def status(self):
        plan = self._plan()
        if plan is None:
            return _("Waiting for the storage plan")
        if not plan:
            return _("Nothing on the disks is erased")
        disks = " ".join(plan_lib.names(plan))
        if self._seeded:
            return _("Erases {}, as the kickstart asks").format(disks)
        if self._confirmed == plan_lib.digest(plan):
            return _("Confirmed: erases {}").format(disks)
        return _("Erases {}: not confirmed").format(disks)

    def refresh(self, args=None):
        super().refresh(args)
        plan = self._plan()
        if plan is None:
            text = _("The storage plan is not ready yet. Go back and check Installation Destination.")
        elif not plan:
            text = _("The storage plan erases nothing that is on the disks now.")
        else:
            disks, systems = self._disks_and_systems(plan)
            text = "\n".join([_("This erases:")] + plan_lib.describe(plan, disks, systems) + [
                "",
                _("Everything listed above is lost when the installation begins."),
                _("To erase it, type {}. To keep it, enter 'c' and change Installation Destination.").format(
                    " ".join(plan_lib.names(plan)))])
            if self._confirmed == plan_lib.digest(plan):
                text += "\n" + _("Confirmed.")
        if self._note:
            text += "\n\n" + self._note
            self._note = ""
        self.window.add_with_separator(TextWidget(text))

    def input(self, args, key):
        plan = self._plan()
        if plan and plan_lib.typed(key, plan):
            self._confirmed = plan_lib.digest(plan)
            return InputState.PROCESSED_AND_CLOSE
        if plan and key and key.strip() and len(key.strip()) > 1:
            self._note = _("'{}' does not name the disks this erases; nothing is confirmed.").format(key.strip())
            return InputState.PROCESSED_AND_REDRAW
        return super().input(args, key)

    def apply(self):
        """Nothing to apply: the answer only lets the summary begin."""
