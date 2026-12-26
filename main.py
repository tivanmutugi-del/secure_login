from kivy.app import App
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.label import Label
from kivy.uix.button import Button
from kivy.uix.textinput import TextInput
from kivy.uix.widget import Widget
from kivy.uix.screenmanager import ScreenManager, Screen
from kivy.core.window import Window
import hashlib
import secrets
import hmac
import json
import os

Window.clearcolor = (0.05, 0.07, 0.15, 1)

ITERATIONS = 200000
current_user = ""

def get_file():
    app = App.get_running_app()
    return os.path.join(app.user_data_dir, "users.json")

def hash_password(password):
    salt = secrets.token_bytes(16)
    hashed = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ITERATIONS)
    return salt.hex(), hashed.hex()

def verify_password(password, salt_hex, stored_hex):
    salt = bytes.fromhex(salt_hex)
    new_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ITERATIONS)
    return hmac.compare_digest(new_hash.hex(), stored_hex)

def load_users():
    path = get_file()
    if os.path.exists(path):
        with open(path, "r") as f:
            return json.load(f)
    return {}

def save_users(users):
    with open(get_file(), "w") as f:
        json.dump(users, f)

class LoginScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.attempts = 0
        layout = BoxLayout(orientation='vertical', padding=20, spacing=15)
        self.heading = Label(text='SECURE LOGIN', font_size=32, color=(0, 0.9, 1, 1), size_hint_y=None, height=120)
        self.sub = Label(text='By Tivan Mutugi', font_size=20, color=(1, 1, 1, 1), size_hint_y=None, height=60)
        self.username = TextInput(hint_text='Username', multiline=False, size_hint_y=None, height=120, font_size=22)
        self.password = TextInput(hint_text='Password', password=True, multiline=False, size_hint_y=None, height=120, font_size=22)
        btn_login = Button(text='LOGIN', font_size=25, size_hint_y=None, height=120, background_color=(0, 0.7, 0.3, 1))
        btn_login.bind(on_press=self.login_pressed)
        btn_create = Button(text='CREATE ACCOUNT', font_size=25, size_hint_y=None, height=120, background_color=(0.1, 0.4, 0.9, 1))
        btn_create.bind(on_press=self.create_pressed)
        layout.add_widget(Widget())
        layout.add_widget(self.heading)
        layout.add_widget(self.sub)
        layout.add_widget(self.username)
        layout.add_widget(self.password)
        layout.add_widget(btn_login)
        layout.add_widget(btn_create)
        layout.add_widget(Widget())
        self.add_widget(layout)

    def login_pressed(self, instance):
        global current_user
        users = load_users()
        username = self.username.text
        password = self.password.text
        if username in users and verify_password(password, users[username]["salt"], users[username]["hash"]):
            current_user = username
            self.attempts = 0
            self.password.text = ""
            self.manager.current = 'dashboard'
        else:
            self.attempts = self.attempts + 1
            self.heading.color = (1, 0.2, 0.2, 1)
            if self.attempts >= 3:
                self.heading.text = 'ACCOUNT LOCKED!'
                self.sub.text = 'Too many attempts'
            else:
                self.heading.text = 'ACCESS DENIED!'
                self.sub.text = 'Left: ' + str(3 - self.attempts)

    def create_pressed(self, instance):
        users = load_users()
        username = self.username.text
        password = self.password.text
        if username == "" or password == "":
            self.heading.text = 'EMPTY BOX!'
            self.heading.color = (1, 0.8, 0, 1)
            self.sub.text = 'Andika username na password'
        elif username in users:
            self.heading.text = 'ALREADY EXISTS!'
            self.heading.color = (1, 0.2, 0.2, 1)
            self.sub.text = 'Chagua username ingine'
        else:
            salt_hex, hash_hex = hash_password(password)
            users[username] = {"salt": salt_hex, "hash": hash_hex}
            save_users(users)
            self.heading.text = 'ACCOUNT CREATED!'
            self.heading.color = (0, 1, 0.4, 1)
            self.sub.text = 'Sasa bonyeza LOGIN'

class DashboardScreen(Screen):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        layout = BoxLayout(orientation='vertical', padding=20, spacing=15)
        self.welcome = Label(text='DASHBOARD', font_size=32, color=(0, 1, 0.4, 1), size_hint_y=None, height=120)
        self.info = Label(text='', font_size=20, color=(1, 1, 1, 1), size_hint_y=None, height=60)
        btn_logout = Button(text='LOGOUT', font_size=25, size_hint_y=None, height=120, background_color=(0.8, 0.2, 0.2, 1))
        btn_logout.bind(on_press=self.logout_pressed)
        layout.add_widget(Widget())
        layout.add_widget(self.welcome)
        layout.add_widget(self.info)
        layout.add_widget(btn_logout)
        layout.add_widget(Widget())
        self.add_widget(layout)

    def on_enter(self):
        users = load_users()
        self.welcome.text = 'Welcome ' + current_user
        self.info.text = 'Total users: ' + str(len(users))

    def logout_pressed(self, instance):
        global current_user
        current_user = ""
        self.manager.current = 'login'

class MyApp(App):
    def build(self):
        sm = ScreenManager()
        sm.add_widget(LoginScreen(name='login'))
        sm.add_widget(DashboardScreen(name='dashboard'))
        return sm

MyApp().run()
