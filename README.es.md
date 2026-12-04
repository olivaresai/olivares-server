<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Idiomas:** [English](./README.md) · **Español** · [简体中文](./README.zh.md) · [Русский](./README.ru.md) · [日本語](./README.ja.md) · [Deutsch](./README.de.md) · [Français](./README.fr.md) · [Українська](./README.uk.md) · [한국어](./README.ko.md) · [Português](./README.pt.md)

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server: un appliance de AlmaLinux 10 en tu red, en línea, que sirve la consola de Olivares AI por HTTPS en el puerto 8443 a cualquier navegador" width="840">
</picture></a>
</div>

**Olivares AI Server** es el appliance de Olivares AI™: una imagen de AlmaLinux 10 con SELinux en modo enforcing que instala Olivares AI y su consola web en el puerto `8443`, una consola local para el propio host y la configuración del primer arranque que pone en marcha el producto. Instálalo una vez en hardware o en una máquina virtual, y todas las personas de tu red usan las herramientas oficiales de IA y los modelos locales desde cualquier navegador, sin instalar nada en sus equipos.

Este repositorio contiene la **receta** del appliance Olivares AI Community: las fuentes, las definiciones de imagen, las unidades de servicio, la política de SELinux y las pruebas con las que se construye la imagen.

## Formatos de imagen

| Formato | Úsalo cuando | De dónde sale el primer administrador |
|---|---|---|
| **ISO** (instalador Anaconda) | Instalas en hardware o en una máquina virtual y quieres elegir el disco, el nombre de host y el administrador en el instalador. | La pantalla de creación de usuario del instalador |
| Disco **qcow2** | Lo ejecutas como máquina virtual en KVM, libvirt o Proxmox. | Una semilla de cloud-init, o la primera ejecución de la consola del producto si no le das ninguna semilla |
| **OVA** | Lo importas en un hipervisor que lee OVF. | Una semilla de cloud-init, la propiedad `olivares-appliance-answers` del OVA o la primera ejecución de la consola del producto |

Lo que necesita la máquina, el documento de respuestas para una instalación desatendida, los puertos y las actualizaciones: [`appliance/INSTALL.md`](/appliance/INSTALL.md).

## Descargar y verificar una imagen

Descarga la imagen (ISO, qcow2 u OVA), `SHA256SUMS-server`, `SHA256SUMS-server.sig` y `SHA256SUMS-server.pem` de la misma versión desde <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release -->. Un archivo de una versión de GitHub no puede superar 2 GiB, por eso las imágenes se sirven desde ahí. La [versión de Server](https://github.com/olivaresai/olivares-server/releases) en GitHub contiene los mismos archivos de sumas de comprobación, las notas de la versión y un enlace a cada imagen.

Antes de escribir una ISO en un medio de instalación o de arrancar una imagen de disco, sigue [Verificar una imagen de Server](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image):

1. Verifica la firma cosign de `SHA256SUMS-server` con la identidad del flujo de trabajo de Server en la etiqueta de la versión.
2. Comprueba el SHA-256 de tu ISO, qcow2 u OVA con esa tabla autenticada.

La identidad de firma de Server es distinta de la identidad de firma de los RPM de Olivares AI Community que se describe en [Cualificación alojada](#cualificación-alojada).

## Del arranque al navegador

1. **Instala o arranca la imagen** en una máquina con conexión de red: instala la ISO, o arranca la imagen de disco qcow2 u OVA ([`appliance/INSTALL.md`](/appliance/INSTALL.md) cubre cada caso, y también las instalaciones desatendidas con un documento de respuestas).
2. **Lee la pantalla del propio host.** Muestra la dirección de configuración, `https://ADDRESS:8443/setup`, y la huella de la autoridad de certificación propia del servidor, sobre la que tu navegador avisa hasta que confíes en ella.
3. **Lee el token de configuración de un solo uso.** En un host instalado, ejecuta `sudo cat /var/lib/olivares-appliance/setup-token`. Una imagen de disco sin administrador del host muestra el token en su propia pantalla.
4. **Abre la dirección desde otra máquina,** compara la huella de la autoridad de certificación con la de la pantalla del host, confía en ella, introduce el token de configuración y crea el primer administrador.
5. **Conecta una herramienta e invita a tu equipo.** Inicia sesión en una herramienta de IA o añade un modelo local en **Herramientas de IA**, inicia una sesión y añade personas en **Personas**.

## Qué hay aquí

| Ruta | Contenido |
|---|---|
| `appliance/answers/` | La herramienta de respuestas sin conexión. Valida un documento de respuestas e imprime un plan. |
| `appliance/cmd/`, `appliance/layer/` | El primer arranque, la consola del host y el canal de actualizaciones con derecho. |
| `appliance/images/` | La receta de la imagen (KIWI), el ensamblado de ISO, qcow2 y OVA, y la cadena de herramientas de compilación fijada. |
| `appliance/selinux/` | El módulo de política de SELinux y las herramientas que lo generan y lo comprueban. |
| `appliance/test/` | La batería de arranque y las pruebas de la receta. |
| `packaging/nfpm/`, `scripts/` | La definición del paquete base y los scripts del repositorio de paquetes. |

[`appliance/README.md`](/appliance/README.md) documenta con detalle el documento de respuestas, el primer arranque y la consola del host.

## Compilar y probar

La receta está escrita contra el código fuente del producto en [olivaresai/olivares](https://github.com/olivaresai/olivares): su código Go importa paquetes del directorio `core/` de ese repositorio. Copia los directorios de primer nivel de este repositorio en una copia de aquel, en las mismas rutas, y ejecuta después las pruebas del módulo desde `appliance/`, que incluye su propio espacio de trabajo de Go para este fin:

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

Algunas pruebas de la receta leen los flujos de trabajo de versión de la compilación que publica las imágenes. Esos flujos y sus ayudantes de publicación se mantienen con la distribución con licencia, así que esas pruebas se omiten aquí y se ejecutan en esa compilación.

Construir una imagen requiere un host compatible con KVM y la cadena de herramientas fijada en `appliance/images/toolchain/`. Sigue [`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md).

## Cualificación alojada

El flujo de trabajo de cualificación toma una versión publicada de Olivares AI Community (X.Y.Z, por defecto <!-- release -->1.0.0<!-- /release -->). Verifica el RPM antes de construir los paquetes del appliance con una clave de firma desechable y después ejecuta las comprobaciones de arranque de la imagen y del instalador.

Cosign se instala en una versión fija del módulo de Go, verificada mediante la base de datos de sumas de comprobación de módulos de Go. Las firmas de las versiones usan la raíz de confianza sin claves de Sigstore: la identidad del certificado debe ser `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>` y su emisor OIDC debe ser `https://token.actions.githubusercontent.com`. Esto fija el flujo de trabajo de firma y la identidad de la etiqueta, no una clave pública almacenada. El `checksums.txt` autenticado debe cubrir tanto el RPM descargado como `release-commit.txt`. La etiqueta del producto clonada debe resolverse a ese commit registrado antes de que sus módulos `core/` y `sdk/` entren en la compilación; una etiqueta movida hace fallar la cualificación. Los fallos de una canalización siguen siendo fallos aunque su salida se guarde con `tee`.

## Ediciones y actualizaciones in situ

Olivares AI Server instala Olivares AI Community. Olivares AI Engineer y Olivares AI Business usan el mismo paquete con licencia. Un contrato de Olivares AI Enterprise especifica las capacidades y el servicio que una empresa acuerda además de Olivares AI Business. El servicio de licencias y el paquete con licencia se distribuyen por separado de esta receta.

Con una licencia instalada y el servidor vinculado a la compra (`olivares license connect start`, aprobado por el propietario de la compra en el portal de clientes), el ayudante `olivares-entitled-repo` de la imagen permite que el gestor de paquetes descargue esos paquetes del canal al que da derecho la licencia, y `olivares-edition.service` cambia el paquete de Olivares AI Community por el de la edición con licencia en el appliance en ejecución, conservando sus datos. Al quitar la licencia, se vuelve al paquete anterior. Ninguna imagen contiene un paquete de Olivares AI Engineer u Olivares AI Business.

## Cómo se genera este repositorio

Este repositorio se genera a partir del código fuente de desarrollo de Olivares AI en cada versión. No abras pull requests aquí: la siguiente versión elimina cualquier cambio hecho aquí. Comunica los problemas y propón cambios en [olivaresai/olivares](https://github.com/olivaresai/olivares/issues).

## Licencia

AGPL-3.0-only. Consulta `LICENSE`, `DISCLAIMER.md` y `NOTICE`. Para comunicar una vulnerabilidad, sigue `SECURITY.md`.
