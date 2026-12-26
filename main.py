
import os
import re
import json
import hmac
import hashlib
import secrets
import time
from datetime import datetime

from kivy.app import App
from kivy.clock import Clock
from kivy.core.window import Window
from kivy.uix.screenmanager import ScreenManager, Screen
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.label import Label
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.scrollview import ScrollView


# =====================================================
# 1. APPLICATION CONFIGURATION
# =====================================================

APP_NAME = "SECURE LOGIN"

BG = (0.04, 0.07, 0.14, 1)
CARD = (0.09, 0.14, 0.24, 1)
BLUE = (0.12, 0.38, 0.78, 1)
CYAN = (0.20, 0.75, 0.95, 1)
WHITE = (1, 1, 1, 1)
GREY = (0.72, 0.78, 0.88, 1)
GREEN = (0.15, 0.70, 0.40, 1)
RED = (0.80, 0.18, 0.20, 1)
PURPLE = (0.35, 0.18, 0.55, 1)

ITERATIONS = 300000
MIN_PW = 8
MAX_PW = 128
MAX_ACTIVITY = 200
MAX_NOTES = 500
MAX_NOTE_LENGTH = 2000

LOCK_SECONDS = 30
SESSION_TIMEOUT = 300


Window.clearcolor = BG


# =====================================================
# 2. USER INTERFACE HELPERS
# =====================================================

def lbl(text, size=18, color=WHITE,
        h=55, bold=False):

    return Label(
        text=str(text),
        font_size=size,
        color=color,
        bold=bold,
        size_hint_y=None,
        height=h,
        halign="center",
        valign="middle"
    )


def btn(text, callback, color=BLUE, h=60):

    button = Button(
        text=text,
        background_normal="",
        background_color=color,
        color=WHITE,
        font_size=16,
        bold=True,
        size_hint_y=None,
        height=h
    )

    button.bind(on_press=callback)
    return button


def inp(hint, password=False, h=60,
        multiline=False):

    return TextInput(
        hint_text=hint,
        password=password,
        multiline=multiline,
        size_hint_y=None,
        height=h,
        background_color=CARD,
        foreground_color=WHITE,
        cursor_color=CYAN,
        hint_text_color=GREY,
        padding=(15, 15)
    )


def make_scroll_label():

    label = Label(
        text="",
        color=WHITE,
        size_hint_y=None,
        halign="left",
        valign="top"
    )

    label.bind(
        width=lambda obj, width:
        setattr(obj, "text_size", (width - 20, None))
    )

    label.bind(
        texture_size=lambda obj, size:
        setattr(obj, "height", size[1] + 25)
    )

    return label


def valid_username(username):

    return bool(
        re.fullmatch(r"[A-Za-z0-9_.-]{3,30}", username)
    )


# =====================================================
# 3. PASSWORD SECURITY
# =====================================================

def hash_pw(password):

    salt = secrets.token_bytes(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    )

    return {
        "algorithm": "pbkdf2_sha256",
        "salt": salt.hex(),
        "hash": hashed.hex(),
        "iterations": ITERATIONS
    }


def verify_pw(password, stored):

    # Support old SHA256 password records.
    if isinstance(stored, str):

        old_hash = hashlib.sha256(
            password.encode("utf-8")
        ).hexdigest()

        return hmac.compare_digest(
            old_hash,
            stored
        )

    try:

        if stored.get("algorithm") != "pbkdf2_sha256":
            return False

        iterations = int(stored["iterations"])

        if not 100000 <= iterations <= 1000000:
            return False

        salt = bytes.fromhex(stored["salt"])
        expected = bytes.fromhex(stored["hash"])

        if len(salt) != 16 or len(expected) != 32:
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, KeyError, AttributeError):
        return False


# =====================================================
# 4. DATABASE STORAGE
# =====================================================

class Store:

    def __init__(self, path):

        self.path = path

        self.data = {
            "users": {},
            "notes": {},
            "admin": None,
            "admin_username": "",
            "activity": []
        }

        self.load()

    def load(self):

        if not os.path.exists(self.path):
            return

        try:

            with open(self.path, "r", encoding="utf-8") as file:
                data = json.load(file)

            if not isinstance(data, dict):
                return

            users = data.get("users", {})
            notes = data.get("notes", {})
            activity = data.get("activity", [])

            self.data["users"] = (
                users if isinstance(users, dict) else {}
            )

            self.data["notes"] = (
                notes if isinstance(notes, dict) else {}
            )

            self.data["admin"] = data.get("admin")

            self.data["admin_username"] = str(
                data.get("admin_username", "")
            )

            self.data["activity"] = (
                activity[-MAX_ACTIVITY:]
                if isinstance(activity, list)
                else []
            )

        except (OSError, ValueError, TypeError):
            print("Database could not be loaded.")

    def save(self):

        directory = os.path.dirname(self.path)

        os.makedirs(directory, exist_ok=True)

        temp_path = self.path + ".tmp"

        try:

            with open(temp_path, "w", encoding="utf-8") as file:

                json.dump(
                    self.data,
                    file,
                    indent=4,
                    ensure_ascii=False
                )

                file.flush()
                os.fsync(file.fileno())

            os.replace(temp_path, self.path)

            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass

        except OSError as error:

            print("Database save error:", error)

            try:
                if os.path.exists(temp_path):
                    os.remove(temp_path)
            except OSError:
                pass

            raise

    def log(self, username, action, status):

        self.data["activity"].append({

            "time": datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            ),

            "username": str(username)[:50],
            "action": str(action)[:60],
            "status": str(status)[:20]

        })

        self.data["activity"] = (
            self.data["activity"][-MAX_ACTIVITY:]
        )

        self.save()


# =====================================================
# 5. LOGIN SCREEN
# =====================================================

class LoginScreen(Screen):

    def __init__(self, store, **kwargs):

        super().__init__(**kwargs)

        self.store = store
        self.failed = {}
        self.locked = {}

        root = BoxLayout(
            orientation="vertical",
            padding=22,
            spacing=12
        )

        root.add_widget(
            lbl("SECURE LOGIN", 30, CYAN, 85, True)
        )

        root.add_widget(
            lbl("Welcome to your secure account", 15, GREY, 45)
        )

        self.msg = lbl("", 15, RED, 55)

        self.user = inp("Username")
        self.pw = inp("Password", True)

        root.add_widget(self.msg)
        root.add_widget(self.user)
        root.add_widget(self.pw)

        root.add_widget(
            btn("LOGIN", self.login, GREEN)
        )

        root.add_widget(
            btn("CREATE ACCOUNT", self.create, BLUE)
        )

        root.add_widget(
            btn("ADMIN LOGIN", self.open_admin, PURPLE)
        )

        root.add_widget(Label())

        root.add_widget(
            lbl("SECURE LOGIN SYSTEM", 12, GREY, 40)
        )

        self.add_widget(root)

    def create(self, *args):

        username = self.user.text.strip()
        password = self.pw.text

        if not valid_username(username):

            self.msg.text = (
                "Username: 3-30 letters, numbers, . _ -"
            )
            self.msg.color = RED
            return

        if not MIN_PW <= len(password) <= MAX_PW:

            self.msg.text = "Password must contain 8-128 characters"
            self.msg.color = RED
            return

        if username in self.store.data["users"]:

            self.msg.text = "Username already exists"
            self.msg.color = RED
            return

        self.store.data["users"][username] = hash_pw(password)
        self.store.data["notes"][username] = []

        try:

            self.store.log(
                username,
                "ACCOUNT CREATION",
                "SUCCESS"
            )

        except OSError:

            self.msg.text = "Could not save account"
            return

        self.pw.text = ""
        self.msg.color = GREEN
        self.msg.text = "Account created successfully"

    def login(self, *args):

        username = self.user.text.strip()
        password = self.pw.text

        now = time.monotonic()

        if now < self.locked.get(username, 0):

            remaining = int(
                self.locked[username] - now
            ) + 1

            self.msg.text = f"Try again in {remaining} seconds"
            return

        stored = self.store.data["users"].get(username)

        if not username or not verify_pw(password, stored):

            self.failed[username] = (
                self.failed.get(username, 0) + 1
            )

            try:
                self.store.log(
                    username or "(empty)",
                    "USER LOGIN",
                    "FAILED"
                )
            except OSError:
                pass

            if self.failed[username] >= 5:

                self.locked[username] = now + LOCK_SECONDS
                self.failed[username] = 0

                self.msg.text = "Too many attempts. Wait 30 seconds."

            else:

                self.msg.text = "Incorrect username or password"

            self.msg.color = RED
            return

        # Upgrade legacy SHA256 password records.
        if isinstance(stored, str):

            self.store.data["users"][username] = hash_pw(password)

            try:
                self.store.save()
            except OSError:
                self.msg.text = "Could not update password storage"
                return

        self.failed.pop(username, None)
        self.locked.pop(username, None)

        try:

            self.store.log(
                username,
                "USER LOGIN",
                "SUCCESS"
            )

        except OSError:

            self.msg.text = "Could not save login activity"
            return

        app = App.get_running_app()

        app.current_user = username
        app.touch_session()

        self.pw.text = ""
        self.msg.text = ""

        self.manager.get_screen("notes").refresh()
        self.manager.current = "notes"

    def open_admin(self, *args):

        self.manager.get_screen("admin_login").refresh()
        self.manager.current = "admin_login"


# =====================================================
# 6. ADMIN LOGIN SCREEN
# =====================================================

class AdminLoginScreen(Screen):

    def __init__(self, store, **kwargs):

        super().__init__(**kwargs)

        self.store = store
        self.failed = 0
        self.locked = 0

        root = BoxLayout(
            orientation="vertical",
            padding=22,
            spacing=12
        )

        self.heading = lbl(
            "ADMIN LOGIN", 28, CYAN, 80, True
        )

        self.msg = lbl("", 15, RED, 50)

        self.username = inp("Admin username")
        self.password = inp("Admin password", True)
        self.confirm = inp("Confirm admin password", True)

        self.submit = btn(
            "LOGIN",
            self.authenticate,
            GREEN
        )

        root.add_widget(self.heading)
        root.add_widget(self.msg)
        root.add_widget(self.username)
        root.add_widget(self.password)
        root.add_widget(self.confirm)
        root.add_widget(self.submit)

        root.add_widget(
            btn("BACK TO USER LOGIN", self.back, CARD)
        )

        root.add_widget(Label())

        self.add_widget(root)

    def refresh(self):

        first = self.store.data["admin"] is None

        self.heading.text = (
            "CREATE ADMIN ACCOUNT"
            if first else "ADMIN LOGIN"
        )

        self.confirm.opacity = 1 if first else 0
        self.confirm.disabled = not first
        self.confirm.height = 60 if first else 0

        self.submit.text = (
            "CREATE ADMIN" if first else "LOGIN"
        )

        self.msg.text = ""
        self.username.text = ""
        self.password.text = ""
        self.confirm.text = ""

    def authenticate(self, *args):

        now = time.monotonic()

        if now < self.locked:

            self.msg.text = (
                f"Wait {int(self.locked - now) + 1} seconds"
            )
            return

        username = self.username.text.strip()
        password = self.password.text

        if not valid_username(username):

            self.msg.text = "Enter a valid admin username"
            return

        if not MIN_PW <= len(password) <= MAX_PW:

            self.msg.text = "Password must contain 8-128 characters"
            return

        if self.store.data["admin"] is None:

            if password != self.confirm.text:

                self.msg.text = "Passwords do not match"
                return

            self.store.data["admin_username"] = username
            self.store.data["admin"] = hash_pw(password)

            try:

                self.store.log(
                    username,
                    "ADMIN ACCOUNT CREATED",
                    "SUCCESS"
                )

            except OSError:

                self.store.data["admin"] = None
                self.store.data["admin_username"] = ""
                self.msg.text = "Could not save admin account"
                return

            self.open_dashboard()
            return

        ok_user = hmac.compare_digest(
            username,
            self.store.data["admin_username"]
        )

        ok_password = verify_pw(
            password,
            self.store.data["admin"]
        )

        if not ok_user or not ok_password:

            self.failed += 1

            try:
                self.store.log(
                    username,
                    "ADMIN LOGIN",
                    "FAILED"
                )
            except OSError:
                pass

            if self.failed >= 5:

                self.locked = now + LOCK_SECONDS
                self.failed = 0

                self.msg.text = (
                    "Too many attempts. Wait 30 seconds."
                )

            else:

                self.msg.text = "Incorrect admin credentials"

            return

        self.failed = 0

        try:

            self.store.log(
                username,
                "ADMIN LOGIN",
                "SUCCESS"
            )

        except OSError:

            self.msg.text = "Could not save admin login"
            return

        self.open_dashboard()

    def open_dashboard(self):

        app = App.get_running_app()

        app.admin_authenticated = True
        app.touch_session()

        self.manager.get_screen(
            "admin_dashboard"
        ).refresh()

        self.manager.current = "admin_dashboard"

    def back(self, *args):

        self.manager.current = "login"


# =====================================================
# 7. USER NOTES SCREEN
# =====================================================

class NotesScreen(Screen):

    def __init__(self, store, **kwargs):

        super().__init__(**kwargs)

        self.store = store

        root = BoxLayout(
            orientation="vertical",
            padding=16,
            spacing=10
        )

        self.heading = lbl(
            "MY NOTES", 26, CYAN, 65, True
        )

        root.add_widget(self.heading)

        scroll = ScrollView()

        self.list = make_scroll_label()

        scroll.add_widget(self.list)
        root.add_widget(scroll)

        self.note = inp(
            "Write a note...",
            h=90,
            multiline=True
        )

        root.add_widget(self.note)

        self.msg = lbl("", 13, GREY, 35)
        root.add_widget(self.msg)

        root.add_widget(
            btn("ADD NOTE", self.add, GREEN)
        )

        root.add_widget(
            btn("LOGOUT", self.logout, RED)
        )

        self.add_widget(root)

    def refresh(self):

        username = App.get_running_app().current_user

        self.heading.text = f"MY NOTES - {username}"

        notes = self.store.data["notes"].get(
            username, []
        )

        self.list.text = "\n\n".join(
            f"{i}. {note}"
            for i, note in enumerate(notes, 1)
        ) or "No notes yet"

    def add(self, *args):

        app = App.get_running_app()
        username = app.current_user

        text = self.note.text.strip()

        if not text:
            self.msg.text = "Write something first"
            return

        if len(text) > MAX_NOTE_LENGTH:
            self.msg.text = "Note is too long"
            return

        notes = self.store.data["notes"].setdefault(
            username, []
        )

        if len(notes) >= MAX_NOTES:
            self.msg.text = "Maximum number of notes reached"
            return

        notes.append(text)

        try:

            self.store.log(
                username,
                "NOTE ADDED",
                "SUCCESS"
            )

        except OSError:

            notes.pop()
            self.msg.text = "Could not save note"
            return

        self.note.text = ""
        self.msg.text = "Note saved successfully"

        self.refresh()

    def logout(self, *args):

        App.get_running_app().current_user = ""
        self.manager.current = "login"


# =====================================================
# 8. ADMIN DASHBOARD
# =====================================================

class AdminDashboard(Screen):

    def __init__(self, store, **kwargs):

        super().__init__(**kwargs)

        self.store = store

        root = BoxLayout(
            orientation="vertical",
            padding=12,
            spacing=8
        )

        root.add_widget(
            lbl("ADMIN CONTROL CENTER", 24, CYAN, 60, True)
        )

        self.stats = lbl("", 17, WHITE, 45, True)
        root.add_widget(self.stats)

        scroll = ScrollView()

        content = BoxLayout(
            orientation="vertical",
            spacing=10,
            padding=8,
            size_hint_y=None
        )

        content.bind(
            minimum_height=content.setter("height")
        )

        self.info = make_scroll_label()
        content.add_widget(self.info)

        # ADD USER

        content.add_widget(
            lbl("ADD NEW USER", 19, CYAN, 45, True)
        )

        self.new_user = inp("New username")
        self.new_pw = inp("New password", True)

        content.add_widget(self.new_user)
        content.add_widget(self.new_pw)

        content.add_widget(
            btn("ADD USER", self.add_user, GREEN)
        )

        # DELETE USER

        content.add_widget(
            lbl("DELETE USER", 19, CYAN, 45, True)
        )

        self.del_user = inp("Username to delete")

        content.add_widget(self.del_user)

        content.add_widget(
            btn("DELETE USER", self.delete_
