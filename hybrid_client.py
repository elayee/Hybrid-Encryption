import wx
import socket
import threading
import hashlib
from Crypto.Random import get_random_bytes
from tcp_by_size import send_with_size, recv_by_size
from TCP_AES import send_with_AES, recv_with_AES
from RSA import RSA_CLASS
import random

DEFAULT_IP = "127.0.0.1"
DEFAULT_PORT = 12345
DH_P = 23
DH_G = 5

def generate_private_key():
    return random.randint(1000, 9999)

def compute_public_key(private_key):
    return pow(DH_G, private_key, DH_P)

def compute_shared_key(public_key, private_key):
    return pow(public_key, private_key, DH_P)

def derive_aes_key(shared_secret: int) -> bytes:
    return hashlib.sha256(str(shared_secret).encode()).digest()

class LoginWindow(wx.Frame):
    def __init__(self, parent):
        super(LoginWindow, self).__init__(parent, title="Login", size=(400, 300))
        panel = wx.Panel(self)

        self.selected_method = None
        self.rsa_obj = None
        self.aes_key = None

        self.username_input = wx.TextCtrl(panel, pos=(75, 20), size=(250, 30))
        self.password_input = wx.TextCtrl(panel, pos=(75, 60), size=(250, 30), style=wx.TE_PASSWORD)
        self.rsa_btn = wx.Button(panel, label="Use RSA", pos=(75, 100), size=(100, 30))
        self.rsa_btn.Bind(wx.EVT_BUTTON, self.select_rsa)
        self.dh_btn = wx.Button(panel, label="Use DH", pos=(225, 100), size=(100, 30))
        self.dh_btn.Bind(wx.EVT_BUTTON, self.select_dh)
        self.login_btn = wx.Button(panel, label="Login", pos=(75, 140), size=(100, 30))
        self.login_btn.Bind(wx.EVT_BUTTON, self.on_login)
        self.signup_btn = wx.Button(panel, label="Sign Up", pos=(225, 140), size=(100, 30))
        self.signup_btn.Bind(wx.EVT_BUTTON, self.on_signup)
        self.status_label = wx.StaticText(panel, label="", pos=(20, 190), size=(360, 20))
        self.error_label = wx.StaticText(panel, label="", pos=(20, 210), size=(360, 20))
        self.error_label.SetForegroundColour("red")

    def select_rsa(self, event):
        self.selected_method = "rsa"
        self.error_label.SetLabel("RSA selected")

    def select_dh(self, event):
        self.selected_method = "dh"
        self.error_label.SetLabel("Diffie-Hellman selected")

    def connect_to_server(self):
        if self.selected_method not in ["rsa", "dh"]:
            self.error_label.SetLabel("Please select RSA or DH before continuing.")
            return False
        try:
            self.sock = socket.socket()
            self.sock.connect((DEFAULT_IP, DEFAULT_PORT))
            send_with_size(self.sock, self.selected_method.encode())
            if self.selected_method == "dh":
                self.do_dh_encryption()
            elif self.selected_method == "rsa":
                self.do_rsa_encryption()
            return True
        except:
            self.error_label.SetLabel("Couldn't connect to server.")
            return False

    def do_dh_encryption(self):
        private_key = generate_private_key()
        public_key = compute_public_key(private_key)
        server_public_key = int(recv_with_AES(self.sock, b'0123456789abcdef').decode())
        send_with_AES(self.sock, str(public_key), b'0123456789abcdef')
        shared_secret = compute_shared_key(server_public_key, private_key)
        self.aes_key = derive_aes_key(shared_secret)

    def do_rsa_encryption(self):
        self.rsa_obj = RSA_CLASS()
        server_public_key = recv_by_size(self.sock)
        self.rsa_obj.set_other_public(server_public_key)
        send_with_size(self.sock, self.rsa_obj.public_key)
        aes_key = get_random_bytes(16)
        self.aes_key = aes_key
        encrypted_key = self.rsa_obj.encrypt_RSA(aes_key)
        send_with_size(self.sock, encrypted_key)

    def on_login(self, event):
        self.error_label.SetLabel("")
        if not self.connect_to_server():
            return
        username = self.username_input.GetValue()
        password = self.password_input.GetValue()
        send_with_AES(self.sock, f"login~{username}~{password}", self.aes_key)
        response = recv_with_AES(self.sock, self.aes_key).decode()
        if response == "OK":
            self.Hide()
            ChatWindow(None, username, self.sock, self.aes_key).Show()
        else:
            self.error_label.SetLabel("Login failed")

    def on_signup(self, event):
        self.error_label.SetLabel("")
        if not self.connect_to_server():
            return
        username = self.username_input.GetValue()
        password = self.password_input.GetValue()
        send_with_AES(self.sock, f"signup~{username}~{password}", self.aes_key)
        response = recv_with_AES(self.sock, self.aes_key).decode()
        if response == "OK":
            self.status_label.SetLabel("Signup successful! Now, please log in...")
            self.Hide()
            LoginWindow(None).Show()
        else:
            self.error_label.SetLabel("Signup failed")

class ChatWindow(wx.Frame):
    def __init__(self, parent, username, sock, aes_key):
        super(ChatWindow, self).__init__(parent, title=f"Chat - {username}", size=(600, 500))
        self.username = username
        self.sock = sock
        self.aes_key = aes_key
        panel = wx.Panel(self)
        self.chat_display = wx.TextCtrl(panel, pos=(20, 20), size=(550, 250), style=wx.TE_MULTILINE | wx.TE_READONLY)
        self.user_to_send = wx.TextCtrl(panel, pos=(20, 280), size=(300, 30))
        self.message_input = wx.TextCtrl(panel, pos=(20, 320), size=(300, 30))
        self.send_to_all_btn = wx.Button(panel, label="Send to All", pos=(340, 280), size=(110, 30))
        self.send_to_all_btn.Bind(wx.EVT_BUTTON, self.send_to_all)
        self.send_to_user_btn = wx.Button(panel, label="Send to User", pos=(340, 320), size=(110, 30))
        self.send_to_user_btn.Bind(wx.EVT_BUTTON, self.send_to_user)
        self.disconnect_btn = wx.Button(panel, label="Disconnect", pos=(460, 300), size=(100, 30))
        self.disconnect_btn.Bind(wx.EVT_BUTTON, self.close)
        self.Bind(wx.EVT_CLOSE, self.close)
        self.recv_thread = threading.Thread(target=self.recv_messages, daemon=True)
        self.recv_thread.start()

    def send_to_all(self, event):
        msg = self.message_input.GetValue()
        send_with_AES(self.sock, f"msg~{self.username}~{msg}", self.aes_key)
        self.message_input.Clear()

    def send_to_user(self, event):
        msg = self.message_input.GetValue()
        user = self.user_to_send.GetValue()
        send_with_AES(self.sock, f"pmsg~{self.username}~{user}~{msg}", self.aes_key)
        self.message_input.Clear()

    def recv_messages(self):
        while True:
            try:
                data = recv_with_AES(self.sock, self.aes_key).decode()
                self.chat_display.AppendText(data + "\n")
            except:
                break

    def close(self, event):
        try:
            send_with_AES(self.sock, f"exit~{self.username}", self.aes_key)
        except:
            pass
        self.sock.close()
        self.Destroy()

def main():
    app = wx.App(False)
    LoginWindow(None).Show()
    app.MainLoop()

if __name__ == "__main__":
    main()
