# CredManager

CredManager es un gestor de credenciales de escritorio hecho en Python con interfaz grafica Qt. Permite guardar accesos de servidores, bases de datos y paginas web usando una contraseña maestra para cifrar las contraseñas almacenadas.

La aplicacion usa SQLite como almacenamiento local y `cryptography/Fernet` para cifrado simetrico derivado desde la contraseña maestra.

## Funcionalidades

- Crear y desbloquear una bóveda con contraseña maestra.
- Guardar credenciales por tipo: `Servidor`, `Base de Datos` o `Pagina Web`.
- Registrar nombre, host, usuario, contraseña y notas.
- Buscar credenciales por nombre, host, usuario o tipo.
- Ocultar o mostrar contraseñas en la tabla.
- Copiar usuario, host o contraseña al portapapeles.
- Limpiar automaticamente el portapapeles despues de 30 segundos.
- Bloquear la app manualmente o por inactividad.
- Importar credenciales desde CSV.
- Exportar credenciales a CSV en texto plano, con confirmacion previa.
- Exportar una copia cifrada en formato `.cmdb`.
- Generar un ejecutable Windows con PyInstaller.

## Requisitos

- Python 3.11 o superior.
- Windows, recomendado para el ejecutable actual.
- Dependencias de Python:

```powershell
pip install -r requirements.txt
```

Dependencias principales:

- `PySide6`: interfaz grafica Qt.
- `cryptography`: derivacion de clave y cifrado.

## Instalacion para desarrollo

Clona el repositorio y crea un entorno virtual:

```powershell
python -m venv .venv
.\.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Ejecuta la aplicacion:

```powershell
python creedmanager.pyw
```

Tambien puede ejecutarse como modulo:

```powershell
python -m credmanager
```

## Crear el ejecutable

El proyecto incluye el archivo `CredManager.spec` para PyInstaller.

Instala PyInstaller si no esta disponible:

```powershell
python -m pip install pyinstaller
```

Genera el `.exe`:

```powershell
python -m PyInstaller --clean --noconfirm CredManager.spec
```

El ejecutable final queda en:

```text
dist/CredManager.exe
```

Nota: `dist/` y `build/` estan ignorados por Git, por lo que el ejecutable no se publica automaticamente en el repositorio.

## Ubicacion de la base de datos

La base de datos se guarda en la carpeta local del usuario:

```text
%LOCALAPPDATA%\CredManager\credmanager.db
```

Si no existe `LOCALAPPDATA`, la aplicacion usa la carpeta base del proyecto o del ejecutable.

El `.gitignore` excluye archivos `*.db*` para evitar publicar credenciales o datos locales por accidente.

## Formato CSV de importacion

El CSV debe incluir estas columnas:

```csv
tipo,nombre,host,usuario,password,notas
```

Ejemplo:

```csv
tipo,nombre,host,usuario,password,notas
Servidor,Servidor QA,10.0.0.15,admin,super-secreto,Acceso interno
Pagina Web,Panel Admin,https://admin.example.com,admin@example.com,otra-clave,Panel principal
```

Los valores permitidos para `tipo` son:

- `Servidor`
- `Base de Datos`
- `Pagina Web`

## Seguridad

CredManager no guarda la contraseña maestra en texto plano.

El flujo de seguridad es:

1. En el primer uso, el usuario crea una contraseña maestra.
2. Se genera una sal aleatoria.
3. Se deriva una clave usando PBKDF2-HMAC-SHA256 con 390000 iteraciones.
4. Se guarda la sal y un verificador cifrado.
5. Cada contraseña de credencial se cifra con Fernet antes de almacenarse en SQLite.

La contraseña maestra no se puede recuperar si se pierde. Sin ella, las contraseñas cifradas existentes no pueden descifrarse.

Advertencia: la exportacion CSV guarda contraseñas en texto plano. La aplicacion pide confirmacion antes de crear ese archivo.

## Estructura del proyecto

```text
CredManager/
├── creedmanager.pyw
├── CredManager.spec
├── requirements.txt
├── 61_85304.ico
└── credmanager/
    ├── __init__.py
    ├── __main__.py
    ├── config.py
    ├── qt_app.py
    ├── repository.py
    ├── security.py
    └── services.py
```

### `creedmanager.pyw`

Punto de entrada principal para Windows. Carga la aplicacion Qt y muestra un aviso si falta `PySide6`.

### `credmanager/config.py`

Define configuracion general:

- Nombre de la aplicacion.
- Tipos de credencial permitidos.
- Tiempo de bloqueo por inactividad.
- Ruta de la base de datos.

### `credmanager/security.py`

Contiene la logica criptografica:

- Derivacion de clave con PBKDF2.
- Generacion de sal.
- Clase `MasterKey` para cifrar y descifrar texto.

### `credmanager/repository.py`

Administra SQLite:

- Creacion del esquema.
- Lectura y escritura de settings.
- Creacion y desbloqueo de contraseña maestra.
- CRUD de credenciales.
- Busqueda de registros.

### `credmanager/services.py`

Contiene operaciones de aplicacion que no dependen de la interfaz:

- Validacion de credenciales.
- Importacion CSV.
- Exportacion CSV.
- Exportacion cifrada `.cmdb`.

### `credmanager/qt_app.py`

Contiene la interfaz grafica en Qt:

- Ventana principal.
- Dialogo de contraseña maestra.
- Dialogo de creacion/edicion de credenciales.
- Tabla de registros.
- Acciones de copiar, importar, exportar y bloquear.

### `CredManager.spec`

Configuracion de PyInstaller para generar `dist/CredManager.exe`, incluyendo el icono de la aplicacion.

## Archivos ignorados

El repositorio ignora:

```text
.venv/
build/
dist/
*.db*
*OLD*
.agents/
__*
```

Esto evita subir entornos virtuales, ejecutables generados, bases de datos locales y archivos temporales.

## Estado del proyecto

El proyecto esta refactorizado para separar la interfaz grafica de la logica de datos, cifrado e import/export. Esto facilita cambiar la interfaz, probar servicios por separado y mantener el codigo sin mezclar responsabilidades.
