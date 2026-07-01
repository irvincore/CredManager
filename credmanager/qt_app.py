from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QTimer, Qt
from PySide6.QtGui import QAction, QIcon, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QStatusBar,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from .config import CREDENTIAL_TYPES, IDLE_LOCK_MS
from .repository import Credential, CredentialRepository
from .security import MasterKey
from .services import (
    export_encrypted_cmdb,
    export_plain_csv,
    import_csv,
    now_text,
    validate_credential,
)


SEARCH_PLACEHOLDER = "Busca por nombre, host o usuario"
COLUMNS = ("ID", "Tipo", "Nombre", "Host", "Usuario", "Contraseña", "Notas", "Actualizado")


def resource_path(relative_path: str) -> Path:
    base_path = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base_path / relative_path


class ActivityFilter(QObject):
    def __init__(self, on_activity):
        super().__init__()
        self.on_activity = on_activity

    def eventFilter(self, watched, event):
        if event.type() in (QEvent.KeyPress, QEvent.MouseMove, QEvent.MouseButtonPress):
            self.on_activity()
        return super().eventFilter(watched, event)


class MasterPasswordDialog(QDialog):
    def __init__(self, repo: CredentialRepository, first_run: bool, parent=None):
        super().__init__(parent)
        self.repo = repo
        self.first_run = first_run
        self.master_key: MasterKey | None = None

        self.setWindowTitle("Crear contraseña maestra" if first_run else "Desbloquear")
        self.setModal(True)
        self.setMinimumWidth(360)

        layout = QVBoxLayout(self)
        title = QLabel("Crea una contraseña maestra" if first_run else "Introduce tu contraseña maestra")
        title.setObjectName("dialogTitle")
        layout.addWidget(title)

        form = QFormLayout()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        form.addRow("Contraseña maestra:", self.password)

        self.repeat_password = QLineEdit()
        self.repeat_password.setEchoMode(QLineEdit.Password)
        if first_run:
            form.addRow("Repetir contraseña:", self.repeat_password)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("Cancelar")
        accept = QPushButton("Aceptar")
        accept.setDefault(True)
        buttons.addWidget(cancel)
        buttons.addWidget(accept)
        layout.addLayout(buttons)

        cancel.clicked.connect(self.reject)
        accept.clicked.connect(self.try_accept)
        self.password.returnPressed.connect(self.try_accept)
        self.repeat_password.returnPressed.connect(self.try_accept)
        self.password.setFocus()

    def try_accept(self) -> None:
        password = self.password.text()
        try:
            if self.first_run:
                if len(password) < 8:
                    raise ValueError("Debe tener al menos 8 caracteres")
                if password != self.repeat_password.text():
                    raise ValueError("Las contraseñas no coinciden")
                self.master_key = self.repo.create_master_key(password)
            else:
                self.master_key = self.repo.unlock_master_key(password)
        except Exception as exc:
            QMessageBox.critical(self, self.windowTitle(), str(exc))
            return
        self.accept()


class CredentialDialog(QDialog):
    def __init__(
        self,
        repo: CredentialRepository,
        master_key: MasterKey,
        record: Credential | None = None,
        parent=None,
    ):
        super().__init__(parent)
        self.repo = repo
        self.master_key = master_key
        self.record = record

        self.setWindowTitle("Nueva credencial" if record is None else f"Editar ID {record.id}")
        self.setModal(True)
        self.setMinimumWidth(540)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.tipo = QComboBox()
        self.tipo.addItems(CREDENTIAL_TYPES)
        self.nombre = QLineEdit()
        self.host = QLineEdit()
        self.usuario = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.notas = QTextEdit()
        self.notas.setFixedHeight(82)

        show_password = QCheckBox("Mostrar")
        show_password.toggled.connect(
            lambda checked: self.password.setEchoMode(QLineEdit.Normal if checked else QLineEdit.Password)
        )

        password_row = QHBoxLayout()
        password_row.addWidget(self.password, 1)
        password_row.addWidget(show_password)

        form.addRow("Tipo:", self.tipo)
        form.addRow("Nombre/Alias:", self.nombre)
        form.addRow("Host/Dirección:", self.host)
        form.addRow("Usuario:", self.usuario)
        form.addRow("Contraseña:", password_row)
        form.addRow("Notas:", self.notas)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = QPushButton("Cancelar")
        save = QPushButton("Guardar")
        save.setDefault(True)
        buttons.addWidget(cancel)
        buttons.addWidget(save)
        layout.addLayout(buttons)

        cancel.clicked.connect(self.reject)
        save.clicked.connect(self.save)

        if record:
            self.tipo.setCurrentText(record.tipo)
            self.nombre.setText(record.nombre)
            self.host.setText(record.host)
            self.usuario.setText(record.usuario)
            try:
                self.password.setText(master_key.decrypt_text(record.password_enc))
            except Exception:
                self.password.setText("<error>")
            self.notas.setPlainText(record.notas)

    def save(self) -> None:
        tipo = self.tipo.currentText().strip()
        nombre = self.nombre.text().strip()
        host = self.host.text().strip()
        usuario = self.usuario.text().strip()
        password = self.password.text()
        notas = self.notas.toPlainText().strip()
        try:
            validate_credential(tipo, nombre, host, usuario, password)
            self.repo.save_credential(
                self.record.id if self.record else None,
                tipo,
                nombre,
                host,
                usuario,
                self.master_key.encrypt_text(password),
                notas,
                now_text(),
            )
        except Exception as exc:
            QMessageBox.critical(self, "Validación", str(exc))
            return
        self.accept()


class CredManagerWindow(QMainWindow):
    def __init__(self, repo: CredentialRepository):
        super().__init__()
        self.repo = repo
        self.master_key: MasterKey | None = None
        self.locked = True
        self.mask_passwords = True
        self.records: dict[int, Credential] = {}

        self.setWindowTitle("CredManager")
        self.resize(1180, 700)
        self.setMinimumSize(980, 600)
        self._build_ui()
        self._install_shortcuts()

        self.idle_timer = QTimer(self)
        self.idle_timer.setInterval(IDLE_LOCK_MS)
        self.idle_timer.timeout.connect(self.lock)
        self.activity_filter = ActivityFilter(self.reset_idle_timer)
        QApplication.instance().installEventFilter(self.activity_filter)

        QTimer.singleShot(0, self.startup_unlock)

    def _build_ui(self) -> None:
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.setContentsMargins(14, 12, 14, 10)
        layout.setSpacing(10)
        self.setCentralWidget(root)

        top = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText(SEARCH_PLACEHOLDER)
        self.search.textChanged.connect(self.refresh)
        clear = QPushButton("Limpiar")
        clear.clicked.connect(self.search.clear)
        self.mask_check = QCheckBox("Ocultar contraseñas")
        self.mask_check.setChecked(True)
        self.mask_check.toggled.connect(self.set_mask_passwords)
        top.addWidget(self.search, 1)
        top.addWidget(clear)
        top.addWidget(self.mask_check)
        layout.addLayout(top)

        toolbar = QToolBar("Acciones")
        toolbar.setMovable(False)
        toolbar.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        self.addToolBar(toolbar)
        self._add_action(toolbar, "Nuevo", "Ctrl+N", self.open_new)
        self._add_action(toolbar, "Editar", "Ctrl+E", self.edit_selected)
        self._add_action(toolbar, "Eliminar", "Del", self.delete_selected)
        toolbar.addSeparator()
        self._add_action(toolbar, "Copiar usuario", "", self.copy_username)
        self._add_action(toolbar, "Copiar host", "", self.copy_host)
        self._add_action(toolbar, "Copiar contraseña", "Ctrl+C", self.copy_password)
        toolbar.addSeparator()
        self._add_action(toolbar, "Importar CSV", "", self.import_csv_file)
        export_button = QPushButton("Exportar")
        export_menu = QMenu(export_button)
        export_menu.addAction("CSV texto plano", self.export_csv_file)
        export_menu.addAction("CMDB cifrado", self.export_cmdb_file)
        export_button.setMenu(export_menu)
        toolbar.addWidget(export_button)
        toolbar.addSeparator()
        self._add_action(toolbar, "Bloquear", "Ctrl+L", self.lock)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.doubleClicked.connect(self.edit_selected)
        self.table.setAlternatingRowColors(True)
        widths = (58, 130, 170, 210, 160, 150, 250, 160)
        for index, width in enumerate(widths):
            self.table.setColumnWidth(index, width)
        layout.addWidget(self.table, 1)

        self.setStatusBar(QStatusBar())
        self.statusBar().showMessage("Bloqueado")

    def _add_action(self, toolbar: QToolBar, text: str, shortcut: str, callback) -> QAction:
        action = QAction(text, self)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        action.triggered.connect(callback)
        toolbar.addAction(action)
        return action

    def _install_shortcuts(self) -> None:
        self.search_action = QAction(self)
        self.search_action.setShortcut(QKeySequence("Ctrl+F"))
        self.search_action.triggered.connect(lambda: self.search.setFocus())
        self.addAction(self.search_action)

    def reset_idle_timer(self) -> None:
        if not self.locked:
            self.idle_timer.start()

    def startup_unlock(self) -> None:
        self.unlock(first_run=not self.repo.has_master_password())

    def unlock(self, first_run: bool = False) -> None:
        dialog = MasterPasswordDialog(self.repo, first_run, self)
        if dialog.exec() == QDialog.Accepted and dialog.master_key:
            self.master_key = dialog.master_key
            self.locked = False
            self.statusBar().showMessage("Desbloqueado")
            self.refresh()
            self.reset_idle_timer()
        elif first_run:
            self.close()

    def lock(self) -> None:
        self.locked = True
        self.master_key = None
        self.records.clear()
        self.table.setRowCount(0)
        self.statusBar().showMessage("Bloqueado")
        self.idle_timer.stop()
        QTimer.singleShot(0, lambda: self.unlock(first_run=not self.repo.has_master_password()))

    def set_mask_passwords(self, checked: bool) -> None:
        self.mask_passwords = checked
        self.refresh()

    def refresh(self) -> None:
        self.table.setRowCount(0)
        if self.locked or not self.master_key:
            return

        rows = self.repo.list_credentials(self.search.text())
        self.records = {row.id: row for row in rows if row.id is not None}
        self.table.setRowCount(len(rows))
        for row_index, record in enumerate(rows):
            if self.mask_passwords:
                password = "************"
            else:
                try:
                    password = self.master_key.decrypt_text(record.password_enc)
                except Exception:
                    password = "<error>"
            values = (
                record.id,
                record.tipo,
                record.nombre,
                record.host,
                record.usuario,
                password,
                record.notas,
                record.updated_at,
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setData(Qt.UserRole, record.id)
                    item.setTextAlignment(Qt.AlignCenter)
                self.table.setItem(row_index, column, item)
        self.statusBar().showMessage(f"{len(rows)} registro(s)")

    def selected_id(self) -> int | None:
        selected = self.table.selectionModel().selectedRows()
        if not selected:
            return None
        item = self.table.item(selected[0].row(), 0)
        return int(item.data(Qt.UserRole)) if item else None

    def require_unlocked(self) -> bool:
        if self.locked or not self.master_key:
            QMessageBox.information(self, "Bloqueado", "Desbloquea primero")
            return False
        return True

    def selected_record(self) -> Credential | None:
        credential_id = self.selected_id()
        if credential_id is None:
            QMessageBox.information(self, "Seleccionar", "Selecciona un registro")
            return None
        record = self.repo.get_credential(credential_id)
        if record is None:
            QMessageBox.critical(self, "Error", "No se encontró el registro seleccionado")
        return record

    def open_new(self) -> None:
        if not self.require_unlocked():
            return
        dialog = CredentialDialog(self.repo, self.master_key, parent=self)
        if dialog.exec() == QDialog.Accepted:
            self.refresh()

    def edit_selected(self) -> None:
        if not self.require_unlocked():
            return
        record = self.selected_record()
        if not record:
            return
        dialog = CredentialDialog(self.repo, self.master_key, record, self)
        if dialog.exec() == QDialog.Accepted:
            self.refresh()

    def delete_selected(self) -> None:
        if not self.require_unlocked():
            return
        record = self.selected_record()
        if not record:
            return
        result = QMessageBox.question(
            self,
            "Eliminar",
            "¿Eliminar el registro seleccionado? Esta acción no se puede deshacer.",
        )
        if result == QMessageBox.Yes:
            self.repo.delete_credential(record.id)
            self.refresh()

    def copy_username(self) -> None:
        if not self.require_unlocked():
            return
        record = self.selected_record()
        if not record:
            return
        self.copy_to_clipboard(record.usuario, "Usuario copiado al portapapeles")

    def copy_host(self) -> None:
        if not self.require_unlocked():
            return
        record = self.selected_record()
        if not record:
            return
        self.copy_to_clipboard(record.host, "Host copiado al portapapeles")

    def copy_password(self) -> None:
        if not self.require_unlocked():
            return
        record = self.selected_record()
        if not record:
            return
        try:
            password = self.master_key.decrypt_text(record.password_enc)
        except Exception as exc:
            QMessageBox.critical(self, "Cifrado", f"No se pudo descifrar: {exc}")
            return
        self.copy_to_clipboard(password, "Contraseña copiada al portapapeles")

    def copy_to_clipboard(self, text: str, message: str) -> None:
        QApplication.clipboard().setText(text)
        QTimer.singleShot(30000, QApplication.clipboard().clear)
        self.statusBar().showMessage(f"{message} (se limpia en 30s)")

    def import_csv_file(self) -> None:
        if not self.require_unlocked():
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Selecciona CSV de credenciales", "", "CSV (*.csv);;Todos (*.*)"
        )
        if not path:
            return
        try:
            count = import_csv(Path(path), self.repo, self.master_key)
        except Exception as exc:
            QMessageBox.critical(self, "Importar CSV", str(exc))
            return
        self.refresh()
        QMessageBox.information(self, "Importar CSV", f"Importados {count} registro(s)")

    def export_csv_file(self) -> None:
        if not self.require_unlocked():
            return
        result = QMessageBox.question(
            self,
            "Exportar CSV texto plano",
            "El CSV contendrá contraseñas en texto plano. ¿Deseas continuar?",
        )
        if result != QMessageBox.Yes:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Guardar como CSV", "credenciales_export.csv", "CSV (*.csv)"
        )
        if not path:
            return
        try:
            count = export_plain_csv(Path(path), self.repo, self.master_key)
        except Exception as exc:
            QMessageBox.critical(self, "Exportar CSV", str(exc))
            return
        QMessageBox.information(self, "Exportar CSV", f"Exportados {count} registro(s)")

    def export_cmdb_file(self) -> None:
        if not self.require_unlocked():
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Guardar base cifrada", "credenciales.cmdb", "CredManager DB (*.cmdb)"
        )
        if not path:
            return
        try:
            count = export_encrypted_cmdb(Path(path), self.repo, self.master_key)
        except Exception as exc:
            QMessageBox.critical(self, "Exportar cifrado", str(exc))
            return
        QMessageBox.information(self, "Exportar cifrado", f"Exportados {count} registro(s)")

    def closeEvent(self, event) -> None:
        self.repo.close()
        super().closeEvent(event)


def run() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("CredManager")
    icon_path = resource_path("61_85304.ico")
    if icon_path.exists():
        app.setWindowIcon(QIcon(str(icon_path)))
    app.setStyleSheet(
        """
        QMainWindow, QDialog {
            background: #f6f7f9;
            color: #1f2933;
        }
        QToolBar {
            background: #ffffff;
            border: 0;
            border-bottom: 1px solid #d8dee6;
            spacing: 6px;
            padding: 8px;
        }
        QLineEdit, QTextEdit, QComboBox {
            background: #ffffff;
            border: 1px solid #c7d0dc;
            border-radius: 5px;
            padding: 7px;
            selection-background-color: #2563eb;
        }
        QPushButton, QToolButton {
            background: #ffffff;
            border: 1px solid #c7d0dc;
            border-radius: 5px;
            padding: 7px 10px;
        }
        QPushButton:hover, QToolButton:hover {
            background: #eef4ff;
            border-color: #8db5ff;
        }
        QPushButton:pressed, QToolButton:pressed {
            background: #dbeafe;
        }
        QHeaderView::section {
            background: #edf1f5;
            border: 0;
            border-right: 1px solid #d5dde7;
            border-bottom: 1px solid #c7d0dc;
            padding: 7px;
            font-weight: 600;
        }
        QTableWidget {
            background: #ffffff;
            alternate-background-color: #f8fafc;
            border: 1px solid #d5dde7;
            gridline-color: #e4e9f0;
            selection-background-color: #dbeafe;
            selection-color: #111827;
        }
        QStatusBar {
            background: #f6f7f9;
            color: #52616f;
        }
        QLabel#dialogTitle {
            font-size: 16px;
            font-weight: 600;
            margin-bottom: 8px;
        }
        """
    )
    window = CredManagerWindow(CredentialRepository())
    window.show()
    return app.exec()
