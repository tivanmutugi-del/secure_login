import os, json, hashlib, secrets, hmac, time
from datetime import datetime
from kivy.app import App
from kivy.core.window import Window
from kivy.uix.screenmanager import ScreenManager, Screen
from kivy.uix.boxlayout import BoxLayout
from kivy.uix.label import Label
from kivy.uix.textinput import TextInput
from kivy.uix.button import Button
from kivy.uix.scrollview import ScrollView

Window.clearcolor = (0.04, 0.07, 0.14, 1)
BG=(0.04,0.07,0.14,1); CARD=(0.09,0.14,0.24,1)
BLUE=(0.12,0.38,0.78,1); CYAN=(0.20,0.75,0.95,1)
WHITE=(1,1,1,1); GREY=(0.72,0.78,0.88,1)
GREEN=(0.15,0.70,0.40,1); RED=(0.80,0.18,0.20,1)
PURPLE=(0.35,0.18,0.55,1)
ITERATIONS=300000; MIN_PW=8; MAX_ACTIVITY=200

def lbl(text,size=18,color=WHITE,h=55,bold=False):
    return Label(text=text,font_size=size,color=color,bold=bold,
        size_hint_y=None,height=h,halign="center",valign="middle")

def btn(text,cb,color=BLUE,h=60):
    b=Button(text=text,background_normal="",background_color=color,
        color=WHITE,font_size=16,bold=True,size_hint_y=None,height=h)
    b.bind(on_press=cb); return b

def inp(hint,password=False,h=60,multiline=False):
    return TextInput(hint_text=hint,password=password,multiline=multiline,
        size_hint_y=None,height=h,background_color=CARD,
        foreground_color=WHITE,cursor_color=CYAN,
        hint_text_color=GREY,padding=(15,15))

def hash_pw(p):
    salt=secrets.token_bytes(16)
    return {"algorithm":"pbkdf2_sha256","salt":salt.hex(),
        "hash":hashlib.pbkdf2_hmac("sha256",p.encode(),salt,ITERATIONS).hex(),
        "iterations":ITERATIONS}

def verify_pw(p,stored):
    if isinstance(stored,str):
        return hmac.compare_digest(
            hashlib.sha256(p.encode()).hexdigest(),stored)
    try:
        if stored["algorithm"]!="pbkdf2_sha256": return False
        it=int(stored["iterations"])
        if not 100000<=it<=1000000: return False
        actual=hashlib.pbkdf2_hmac("sha256",p.encode(),
            bytes.fromhex(stored["salt"]),it)
        return hmac.compare_digest(actual,bytes.fromhex(stored["hash"]))
    except Exception:
        return False

class Store:
    def __init__(self,path):
        self.path=path
        self.data={"users":{},"notes":{},"admin":None,
            "admin_username":"","activity":[]}
        if os.path.exists(path):
            try:
                with open(path,encoding="utf-8") as f:
                    d=json.load(f)
                for k in self.data:
                    if k in d: self.data[k]=d[k]
            except Exception: pass
    def save(self):
        os.makedirs(os.path.dirname(self.path),exist_ok=True)
        tmp=self.path+".tmp"
        with open(tmp,"w",encoding="utf-8") as f:
            json.dump(self.data,f,indent=4)
        os.replace(tmp,self.path)
    def log(self,user,action,status):
        self.data["activity"].append({
            "time":datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "username":str(user)[:50],"action":action,"status":status})
        self.data["activity"]=self.data["activity"][-MAX_ACTIVITY:]
        self.save()  
        
  class LoginScreen(Screen):
    def __init__(self,store,**kw):
        super().__init__(**kw)
        self.store=store; self.failed={}; self.locked={}
        root=BoxLayout(orientation="vertical",padding=22,spacing=12)
        root.add_widget(lbl("SECURE LOGIN",30,CYAN,85,True))
        root.add_widget(lbl("Welcome to your secure account",15,GREY,45))
        self.msg=lbl("",15,RED,55)
        self.user=inp("Username"); self.pw=inp("Password",True)
        root.add_widget(self.msg)
        root.add_widget(self.user); root.add_widget(self.pw)
        root.add_widget(btn("LOGIN",self.login,GREEN))
        root.add_widget(btn("CREATE ACCOUNT",self.create,BLUE))
        root.add_widget(btn("ADMIN LOGIN",self.open_admin,PURPLE))
        root.add_widget(Label())
        root.add_widget(lbl("SECURE LOGIN SYSTEM",12,GREY,40))
        self.add_widget(root)

    def create(self,*a):
        u=self.user.text.strip(); p=self.pw.text
        if not u or not p:
            self.msg.text="Enter username and password"; return
        if len(p)<MIN_PW:
            self.msg.text="Password must have at least 8 characters"; return
        if u in self.store.data["users"]:
            self.msg.text="Username already exists"; return
        self.store.data["users"][u]=hash_pw(p)
        self.store.data["notes"][u]=[]
        self.store.log(u,"ACCOUNT CREATION","SUCCESS")
        self.pw.text=""; self.msg.color=GREEN
        self.msg.text="Account created successfully"

    def login(self,*a):
        u=self.user.text.strip(); p=self.pw.text
        now=time.monotonic()
        if now<self.locked.get(u,0):
            self.msg.text=f"Try again in {int(self.locked[u]-now)+1} seconds"
            return
        stored=self.store.data["users"].get(u)
        if not u or not verify_pw(p,stored):
            self.failed[u]=self.failed.get(u,0)+1
            self.store.log(u or "(empty)","USER LOGIN","FAILED")
            if self.failed[u]>=5:
                self.locked[u]=now+30; self.failed[u]=0
                self.msg.text="Too many attempts. Wait 30 seconds."
            else:
                self.msg.text="Incorrect username or password"
            self.msg.color=RED; return
        if isinstance(stored,str):
            self.store.data["users"][u]=hash_pw(p); self.store.save()
        self.failed.pop(u,None); self.locked.pop(u,None)
        self.store.log(u,"USER LOGIN","SUCCESS")
        App.get_running_app().current_user=u
        self.pw.text=""; self.msg.text=""
        self.manager.get_screen("notes").refresh()
        self.manager.current="notes"

    def open_admin(self,*a):
        self.manager.get_screen("admin_login").refresh()
        self.manager.current="admin_login"

class AdminLoginScreen(Screen):
    def __init__(self,store,**kw):
        super().__init__(**kw)
        self.store=store; self.failed=0; self.locked=0
        root=BoxLayout(orientation="vertical",padding=22,spacing=12)
        self.heading=lbl("ADMIN LOGIN",28,CYAN,80,True)
        self.msg=lbl("",15,RED,50)
        self.username=inp("Admin username")
        self.password=inp("Admin password",True)
        self.confirm=inp("Confirm admin password",True)
        self.submit=btn("LOGIN",self.authenticate,GREEN)
        root.add_widget(self.heading); root.add_widget(self.msg)
        root.add_widget(self.username); root.add_widget(self.password)
        root.add_widget(self.confirm); root.add_widget(self.submit)
        root.add_widget(btn("BACK TO USER LOGIN",self.back,CARD))
        root.add_widget(Label())
        self.add_widget(root)

    def refresh(self):
        first=self.store.data["admin"] is None
        self.heading.text="CREATE ADMIN ACCOUNT" if first else "ADMIN LOGIN"
        self.confirm.opacity=1 if first else 0
        self.confirm.disabled=not first
        self.confirm.height=60 if first else 0
        self.submit.text="CREATE ADMIN" if first else "LOGIN"
        self.msg.text=""; self.username.text=""
        self.password.text=""; self.confirm.text=""

    def authenticate(self,*a):
        now=time.monotonic()
        if now<self.locked:
            self.msg.text=f"Wait {int(self.locked-now)+1} seconds"; return
        u=self.username.text.strip(); p=self.password.text
        if not u or not p:
            self.msg.text="Fill in required fields"; return
        if self.store.data["admin"] is None:
            if len(p)<MIN_PW:
                self.msg.text="Password needs at least 8 characters"; return
            if p!=self.confirm.text:
                self.msg.text="Passwords do not match"; return
            self.store.data["admin_username"]=u
            self.store.data["admin"]=hash_pw(p)
            self.store.log(u,"ADMIN ACCOUNT CREATED","SUCCESS")
            self.manager.get_screen("admin_dashboard").refresh()
            self.manager.current="admin_dashboard"; return
        ok_user=hmac.compare_digest(u,self.store.data["admin_username"])
        ok_pw=verify_pw(p,self.store.data["admin"])
        if not ok_user or not ok_pw:
            self.failed+=1
            self.store.log(u,"ADMIN LOGIN","FAILED")
            if self.failed>=5:
                self.locked=now+30; self.failed=0
                self.msg.text="Too many attempts. Wait 30 seconds."
            else:
                self.msg.text="Incorrect admin credentials"
            return
        self.failed=0
        self.store.log(u,"ADMIN LOGIN","SUCCESS")
        self.manager.get_screen("admin_dashboard").refresh()
        self.manager.current="admin_dashboard"

    def back(self,*a):
        self.manager.current="login"
        
class NotesScreen(Screen):
    def __init__(self,store,**kw):
        super().__init__(**kw)
        self.store=store
        root=BoxLayout(orientation="vertical",padding=16,spacing=10)
        self.heading=lbl("MY NOTES",26,CYAN,65,True)
        root.add_widget(self.heading)
        scroll=ScrollView()
        self.list=Label(text="",color=WHITE,size_hint_y=None,
            halign="left",valign="top")
        self.list.bind(texture_size=lambda o,s:setattr(o,"height",s[1]+20))
        scroll.add_widget(self.list)
        root.add_widget(scroll)
        self.note=inp("Write a note...",h=90,multiline=True)
        root.add_widget(self.note)
        root.add_widget(btn("ADD NOTE",self.add,GREEN))
        root.add_widget(btn("LOGOUT",self.logout,RED))
        self.add_widget(root)

    def refresh(self):
        u=App.get_running_app().current_user
        self.heading.text=f"MY NOTES - {u}"
        notes=self.store.data["notes"].get(u,[])
        self.list.text="\n\n".join(
            f"{i}. {n}" for i,n in enumerate(notes,1)) or "No notes yet"

    def add(self,*a):
        u=App.get_running_app().current_user
        text=self.note.text.strip()
        if not text: return
        self.store.data["notes"].setdefault(u,[]).append(text)
        self.store.log(u,"NOTE ADDED","SUCCESS")
        self.note.text=""; self.refresh()

    def logout(self,*a):
        App.get_running_app().current_user=""
        self.manager.current="login"

class AdminDashboard(Screen):
    def __init__(self,store,**kw):
        super().__init__(**kw)
        self.store=store
        root=BoxLayout(orientation="vertical",padding=12,spacing=8)
        root.add_widget(lbl("ADMIN CONTROL CENTER",24,CYAN,60,True))
        self.stats=lbl("",17,WHITE,45,True)
        root.add_widget(self.stats)
        scroll=ScrollView()
        content=BoxLayout(orientation="vertical",spacing=10,
            padding=8,size_hint_y=None)
        content.bind(minimum_height=content.setter("height"))
        self.info=Label(text="",color=WHITE,size_hint_y=None,
            halign="left",valign="top")
        self.info.bind(texture_size=lambda o,s:setattr(o,"height",s[1]+20))
        content.add_widget(self.info)
        content.add_widget(lbl("ADD NEW USER",19,CYAN,45,True))
        self.new_user=inp("New username")
        self.new_pw=inp("New password",True)
        content.add_widget(self.new_user); content.add_widget(self.new_pw)
        content.add_widget(btn("ADD USER",self.add_user,GREEN))
        content.add_widget(lbl("DELETE USER",19,CYAN,45,True))
        self.del_user=inp("Username to delete")
        content.add_widget(self.del_user)
        content.add_widget(btn("DELETE USER",self.delete_user,RED))
        content.add_widget(btn("VIEW DEVICE INFORMATION",
            self.device_info,BLUE))
        content.add_widget(btn("REFRESH DASHBOARD",self.refresh,BLUE))
        scroll.add_widget(content)
        root.add_widget(scroll)
        root.add_widget(btn("ADMIN LOGOUT",self.logout,RED,65))
        self.add_widget(root)

    def refresh(self,*a):
        users=self.store.data["users"]
        self.stats.text=f"REGISTERED USERS: {len(users)}"
        lines=["USERS:"]
        lines+= [f"- {u}" for u in sorted(users)] or ["No users"]
        lines+=["","LOGIN ACTIVITY:"]
        for item in reversed(self.store.data["activity"][-30:]):
            lines.append(f"{item.get('time','')} | "
                f"{item.get('username','')} | "
                f"{item.get('action','')} | {item.get('status','')}")
        self.info.text="\n".join(lines)

    def add_user(self,*a):
        u=self.new_user.text.strip(); p=self.new_pw.text
        if not u or len(p)<MIN_PW or u in self.store.data["users"]:
            self.info.text="Check username and password (8+ characters)"
            return
        self.store.data["users"][u]=hash_pw(p)
        self.store.data["notes"][u]=[]
        self.store.log(u,"USER ADDED BY ADMIN","SUCCESS")
        self.new_user.text=""; self.new_pw.text=""
        self.refresh()

    def delete_user(self,*a):
        u=self.del_user.text.strip()
        if u in self.store.data["users"]:
            del self.store.data["users"][u]
            self.store.data["notes"].pop(u,None)
            self.store.log(u,"USER DELETED BY ADMIN","SUCCESS")
        self.del_user.text=""
        self.refresh()

    def device_info(self,*a):
        try:
            from jnius import autoclass
            Build=autoclass("android.os.Build")
            Version=autoclass("android.os.Build$VERSION")
            self.info.text=(
                f"Manufacturer: {Build.MANUFACTURER}\n"
                f"Model: {Build.MODEL}\n"
                f"Android: {Version.RELEASE}\n"
                f"SDK: {Version.SDK_INT}")
        except Exception:
            self.info.text="Device information is only on Android"

    def logout(self,*a):
        self.manager.current="login"

class SecureLoginApp(App):
    current_user=""
    def build(self):
        path=os.path.join(self.user_data_dir,"data.json")
        store=Store(path)
        sm=ScreenManager()
        sm.add_widget(LoginScreen(store,name="login"))
        sm.add_widget(NotesScreen(store,name="notes"))
        sm.add_widget(AdminLoginScreen(store,name="admin_login"))
        sm.add_widget(AdminDashboard(store,name="admin_dashboard"))
        return sm

if __name__=="__main__":
    SecureLoginApp().run()
