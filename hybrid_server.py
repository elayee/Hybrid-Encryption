import socket
import threading
import hashlib
import os
import pickle
import random
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
from tcp_by_size import send_with_size, recv_by_size
from TCP_AES import send_with_AES, recv_with_AES

HOST = "0.0.0.0"
PORT = 12345
DH_P = 23
DH_G = 5
STATIC_AES_KEY = b'0123456789abcdef'

users_file = "users.pkl"
users = {}
clients = {}
client_keys = {}

def generate_private_key():
    return random.randint(1000, 9999)

def compute_public_key(private_key):
    return pow(DH_G, private_key, DH_P)

def compute_shared_key(public_key, private_key):
    return pow(public_key, private_key, DH_P)

def derive_aes_key(shared_secret: int) -> bytes:
    return hashlib.sha256(str(shared_secret).encode()).digest()

def load_users():
    global users
    if os.path.exists(users_file):
        with open(users_file, "rb") as f:
            users = pickle.load(f)

def save_users():
    with open(users_file, "wb") as f:
        pickle.dump(users, f)

def hash_password(password, salt):
    return hashlib.sha256((password + salt).encode()).hexdigest()

def handle_client(sock, addr):
    username = None
    try:
        method = recv_by_size(sock).decode()

        if method == "dh":
            private_key = generate_private_key()
            public_key = compute_public_key(private_key)
            send_with_AES(sock, str(public_key), STATIC_AES_KEY)
            client_public_key = int(recv_with_AES(sock, STATIC_AES_KEY).decode())
            shared_secret = compute_shared_key(client_public_key, private_key)
            AES_KEY = derive_aes_key(shared_secret)

        elif method == "rsa":
            server_rsa = RSA.generate(2048)
            server_private = server_rsa
            server_public = server_rsa.public_key().export_key()
            send_with_size(sock, server_public)
            client_public_key = recv_by_size(sock)
            decryptor = PKCS1_v1_5.new(server_private)
            encrypted_aes = recv_by_size(sock)
            AES_KEY = decryptor.decrypt(encrypted_aes, None)
            if AES_KEY is None or len(AES_KEY) not in (16, 24, 32):
                sock.close()
                return
        else:
            sock.close()
            return

        client_keys[sock] = AES_KEY

        data = recv_with_AES(sock, AES_KEY).decode()
        cmd, user, pwd = data.split("~")

        if cmd == "signup":
            if user in users:
                send_with_AES(sock, "Already Exist", AES_KEY)
            else:
                salt = os.urandom(16).hex()
                users[user] = (hash_password(pwd, salt), salt)
                save_users()
                send_with_AES(sock, "OK", AES_KEY)
        elif cmd == "login":
            if user not in users:
                send_with_AES(sock, "FAIL", AES_KEY)
                return
            password_hash, salt = users[user]
            if password_hash == hash_password(pwd, salt):
                username = user
                clients[username] = sock
                send_with_AES(sock, "OK", AES_KEY)
            else:
                send_with_AES(sock, "FAIL", AES_KEY)
                return

        while username:
            data = recv_with_AES(sock, AES_KEY).decode()
            if data.startswith("msg~"):
                _, sender, msg = data.split("~", 2)
                for client in clients.values():
                    send_with_AES(client, f"{sender}: {msg}", client_keys[client])
            elif data.startswith("pmsg~"):
                _, sender, receiver, msg = data.split("~", 3)
                if receiver in clients:
                    send_with_AES(clients[receiver], f"{sender} to {receiver}: {msg}", client_keys[clients[receiver]])
                    send_with_AES(sock, f"{sender} to {receiver}: {msg}", AES_KEY)
            elif data.startswith("exit~"):
                break

    except:
        pass
    finally:
        if username in clients:
            del clients[username]
        if sock in client_keys:
            del client_keys[sock]
        sock.close()

def main():
    load_users()
    server = socket.socket()
    server.bind((HOST, PORT))
    server.listen()
    while True:
        client_sock, client_addr = server.accept()
        threading.Thread(target=handle_client, args=(client_sock, client_addr), daemon=True).start()

if __name__ == "__main__":
    main()
