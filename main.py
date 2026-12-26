
import os
import json
import hashlib
import secrets
import hmac
import time

from kivy.app import App
from kivy.uix.screenmanager import ScreenManager, Screen
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.label import Label
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.scrollview import ScrollView
from kivy.core.window import Window

# ==============================
# APP SETTINGS
# ==============================

Window.clearcolor = (0.04, 0.05, 0.12, 1)

ITERATIONS = 300000
MIN_PASSWORD_LENGTH = 8


# ==============================
# PASSWORD SECURITY
# ==============================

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

    # Support old SHA-256 accounts
    if isinstance(stored, str):
        old_hash = hashlib.sha256(
            password.encode("utf-8")
        ).hexdigest()

        return hmac.compare_digest(old_hash, stored)

    try:
        salt = bytes.fromhex(stored["salt"])
        expected = bytes.fromhex(stored["hash"])
        iterations = int(stored["iterations"])

        if stored["algorithm"] != "pbkdf2_sha256":
            return False

        if not 100000 <= iterations <= 1000000:
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, KeyError):
        return False


# ==============================
# DATA STORAGE
# ==============================

class Store:

    def __init__(self, path):
        self.path = path
        self.data = {
            "users": {},
            "notes": {}
        }

        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    loaded = json.load(f)

                if isinstance(loaded, dict):
                    if isinstance(loaded.get("users"), dict) and isinstance(loaded.get("notes"), dict):
                        self.data = loaded

            except (OSError, ValueError):
                pass

    def save(self):
        temp_path = self.path + ".tmp"

        with open(temp_path, "w") as f:
            json.dump(self.data, f)

        os.replace(temp_path, self.path)


# ==============================
# LOGIN SCREEN
# ==============================

class LoginScreen(Screen):

    def __init__(self, store, **kw):
        super().__init__(**kw)

        self.store = store

        self.failed_attempts = {}
        self.locked_until = {}

        lay = BoxLayout(
            orientation="vertical",
            padding=20,
            spacing=15
        )

        lay.add_widget(Label(
            text="SECURE LOGIN",
            font_size=32,
            bold=True
        ))

        self.msg = Label(
            text="",
            color=(1, 0.3, 0.3, 1),
            font_size=20
        )

        lay.add_widget(self.msg)

        self.user = TextInput(
            hint_text="Username",
            multiline=False,
            size_hint_y=None,
            height=110
        )

        self.pw = TextInput(
            hint_text="Password",
            password=True,
            multiline=False,
            size_hint_y=None,
            height=110
        )

        lay.add_widget(self.user)
        lay.add_widget(self.pw)

        b1 = Button(
            text="LOGIN",
            background_color=(0, 0.35, 0.15, 1),
            size_hint_y=None,
            height=110
        )

        b1.bind(on_press=self.login)

        b2 = Button(
            text="CREATE ACCOUNT",
            background_color=(0.05, 0.15, 0.4, 1),
            size_hint_y=None,
            height=110
        )

        b2.bind(on_press=self.create)

        lay.add_widget(b1)
        lay.add_widget(b2)
        lay.add_widget(Label(text=""))

        self.add_widget(lay)

    # CREATE ACCOUNT

    def create(self, *a):

        u = self.user.text.strip()
        p = self.pw.text

        if not u or not p:
            self.msg.text = "Jaza username na password"
            return

        if len(p) < MIN_PASSWORD_LENGTH:
            self.msg.text = "Password must have at least 8 characters"
            return

        if u in self.store.data["users"]:
            self.msg.text = (
                "ALREADY EXISTS!\n"
                "Chagua username ingine"
            )
            return

        self.store.data["users"][u] = hash_pw(p)
        self.store.data["notes"][u] = []

        self.store.save()

        self.msg.color = (0.3, 1, 0.3, 1)
        self.msg.text = "Account imeundwa, sasa LOGIN"

        self.pw.text = ""

    # LOGIN

    def login(self, *a):

        u = self.user.text.strip()
        p = self.pw.text

        now = time.monotonic()

        if now < self.locked_until.get(u, 0):

            remaining = int(
                self.locked_until[u] - now
            ) + 1

            self.msg.text = (
                f"Try again in {remaining} seconds"
            )

            return

        stored = self.store.data["users"].get(u)

        if not u or not verify_pw(p, stored):

            self.failed_attempts[u] = (
                self.failed_attempts.get(u, 0) + 1
            )

            if self.failed_attempts[u] >= 5:

                self.locked_until[u] = now + 30
                self.failed_attempts[u] = 0

                self.msg.text = (
                    "Too many attempts. Wait 30 seconds."
                )

            else:
                self.msg.text = (
                    "Username au password si sahihi"
                )

            self.msg.color = (1, 0.3, 0.3, 1)

            return

        # Upgrade old SHA-256 accounts

        if isinstance(stored, str):
            self.store.data["users"][u] = hash_pw(p)
            self.store.save()

        self.failed_attempts.pop(u, None)
        self.locked_until.pop(u, None)

        app = App.get_running_app()
        app.current_user = u

        self.pw.text = ""
        self.msg.text = ""

        self.manager.get_screen("notes").refresh()
        self.manager.current = "notes"


# ==============================
# NOTES SCREEN
# ==============================

class NotesScreen(Screen):

    def __init__(self, store, **kw):
        super().__init__(**kw)

        self.store = store
        self.selected = None

        lay = BoxLayout(
            orientation="vertical",
            padding=15,
            spacing=10
        )

        self.title_lbl = Label(
            text="MY NOTES",
            font_size=28,
            bold=True,
            size_hint_y=None,
            height=60
        )

        lay.add_widget(self.title_lbl)

        self.note_title = TextInput(
            hint_text="Title ya note",
            multiline=False,
            size_hint_y=None,
            height=80
        )

        self.note_body = TextInput(
            hint_text="Andika note yako hapa...",
            size_hint_y=None,
            height=220
        )

        lay.add_widget(self.note_title)
        lay.add_widget(self.note_body)

        row = BoxLayout(
            spacing=10,
            size_hint_y=None,
            height=90
        )

        buttons = [
            ("SAVE", (0, 0.4, 0.15, 1), self.save_note),
            ("NEW", (0.05, 0.15, 0.4, 1), self.new_note),
            ("DELETE", (0.5, 0.05, 0.05, 1), self.delete_note)
        ]

        for txt, col, fn in buttons:

            b = Button(
                text=txt,
                background_color=col
            )

            b.bind(on_press=fn)
            row.add_widget(b)

        lay.add_widget(row)

        self.scroll = ScrollView()

        self.list_lay = BoxLayout(
            orientation="vertical",
            spacing=8,
            size_hint_y=None
        )

        self.list_lay.bind(
            minimum_height=self.list_lay.setter("height")
        )

        self.scroll.add_widget(self.list_lay)
        lay.add_widget(self.scroll)

        out = Button(
            text="LOGOUT",
            background_color=(0.3, 0.3, 0.3, 1),
            size_hint_y=None,
            height=80
        )

        out.bind(on_press=self.logout)

        lay.add_widget(out)

        self.add_widget(lay)

    # GET USER NOTES

    def my_notes(self):

        u = App.get_running_app().current_user

        return self.store.data["notes"].setdefault(u, [])

    # REFRESH NOTES

    def refresh(self):

        u = App.get_running_app().current_user

        self.title_lbl.text = "MY NOTES - " + u

        self.list_lay.clear_widgets()

        for i, n in enumerate(self.my_notes()):

            b = Button(
                text=n["title"] or "(bila title)",
                size_hint_y=None,
                height=80,
                background_color=(0.1, 0.1, 0.25, 1)
            )

            b.bind(
                on_press=lambda btn, idx=i: self.open_note(idx)
            )

            self.list_lay.add_widget(b)

    # OPEN NOTE

    def open_note(self, idx):

        n = self.my_notes()[idx]

        self.selected = idx

        self.note_title.text = n["title"]
        self.note_body.text = n["body"]

    # NEW NOTE

    def new_note(self, *a):

        self.selected = None

        self.note_title.text = ""
        self.note_body.text = ""

    # SAVE NOTE

    def save_note(self, *a):

        notes = self.my_notes()

        note = {
            "title": self.note_title.text.strip(),
            "body": self.note_body.text.strip()
        }

        if not note["title"] and not note["body"]:
            return

        if self.selected is None:
            notes.append(note)

        else:
            notes[self.selected] = note

        self.store.save()

        self.new_note()
        self.refresh()

    # DELETE NOTE

    def delete_note(self, *a):

        if self.selected is not None:

            del self.my_notes()[self.selected]

            self.store.save()

            self.new_note()
            self.refresh()

    # LOGOUT

    def logout(self, *a):

        app = App.get_running_app()

        app.current_user = ""

        self.new_note()

        login = self.manager.get_screen("login")

        login.user.text = ""
        login.pw.text = ""
        login.msg.text = ""

        self.manager.current = "login"


# ==============================
# MAIN APPLICATION
# ==============================

class SecureLoginApp(App):

    current_user = ""

    def build(self):

        store = Store(
            os.path.join(
                self.user_data_dir,
                "data.json"
            )
        )

        sm = ScreenManager()

        sm.add_widget(
            LoginScreen(store, name="login")
        )

        sm.add_widget(
            NotesScreen(store, name="notes")
        )

        return sm


# ==============================
# RUN APPLICATION
# ==============================

if __name__ == "__main__":
    SecureLoginApp().run()


    
