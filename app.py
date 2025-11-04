import tkinter as tk
from tkinter import ttk, messagebox
import ttkbootstrap as tb
from ttkbootstrap.constants import SUCCESS, INFO
from random import randint
from Crypto.Util import number

def xor_cipher(text, key):
    if not key:
        return "Clave vacía."
    return ''.join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(text))

def caesar_cipher(text, shift, decrypt=False):
    try:
        shift = int(shift)
    except:
        return "La clave debe ser un número."
    result = ""
    for char in text:
        if char.isalpha():
            base = 65 if char.isupper() else 97
            shift_dir = -shift if decrypt else shift
            result += chr((ord(char) - base + shift_dir) % 26 + base)
        else:
            result += char
    return result

def vigenere_cipher(text, key, decrypt=False):
    if not key:
        return "Clave vacía."
    result = ""
    key = key.upper()
    for i, c in enumerate(text):
        if c.isalpha():
            base = 65 if c.isupper() else 97
            k = ord(key[i % len(key)]) - 65
            shift = -k if decrypt else k
            result += chr((ord(c) - base + shift) % 26 + base)
        else:
            result += c
    return result

def playfair_prepare_key(key):
    cleaned = []
    for c in key.upper().replace("J", "I"):
        if c.isalpha() and c not in cleaned:
            cleaned.append(c)
    key_str = "".join(cleaned)
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    for c in alphabet:
        if c not in key_str:
            key_str += c
    return [list(key_str[i:i+5]) for i in range(0, 25, 5)]

def playfair_find_pos(matrix, c):
    for i, row in enumerate(matrix):
        for j, val in enumerate(row):
            if val == c:
                return i, j
    return None, None

def playfair_cipher(text, key, decrypt=False):
    if not key:
        return "Clave vacía."
    txt = "".join(ch for ch in text.upper() if ch.isalpha()).replace("J", "I")
    matrix = playfair_prepare_key(key)
    pairs = []
    i = 0
    while i < len(txt):
        a = txt[i]
        b = txt[i+1] if i+1 < len(txt) else "X"
        if a == b:
            pairs.append((a, "X"))
            i += 1
        else:
            pairs.append((a, b))
            i += 2
    result = ""
    for a, b in pairs:
        r1, c1 = playfair_find_pos(matrix, a)
        r2, c2 = playfair_find_pos(matrix, b)
        if r1 is None or r2 is None:
            continue
        if r1 == r2:
            shift = -1 if decrypt else 1
            result += matrix[r1][(c1 + shift) % 5] + matrix[r2][(c2 + shift) % 5]
        elif c1 == c2:
            shift = -1 if decrypt else 1
            result += matrix[(r1 + shift) % 5][c1] + matrix[(r2 + shift) % 5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result

def diffie_hellman_generate():
    p = number.getPrime(16)
    g = randint(2, p - 2)
    a = randint(1, p - 2)
    A = pow(g, a, p)
    return p, g, a, A

def diffie_hellman_shared(p, a, B):
    return pow(B, a, p)

def generate_rsa_keys(bits=512):
    p = number.getPrime(bits // 2)
    q = number.getPrime(bits // 2)
    while p == q:
        q = number.getPrime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = pow(e, -1, phi)
    return (e, n), (d, n)

def rsa_encrypt(text, pubkey):
    e, n = pubkey
    data = int.from_bytes(text.encode(), 'big')
    return pow(data, e, n)

def rsa_decrypt(cipher_int, privkey):
    d, n = privkey
    data = pow(int(cipher_int), d, n)
    return data.to_bytes((data.bit_length() + 7) // 8, 'big').decode(errors='ignore')

class CryptoStudioApp(tb.Window):
    def __init__(self):
        super().__init__(title="Crypto Studio", themename="superhero")
        self.geometry("720x600")
        self.resizable(False, False)
        self.build_ui()

    def build_ui(self):
        ttk.Label(self, text="🔐 Crypto Studio", font=("Segoe UI", 24, "bold")).pack(pady=20)

        frame = ttk.Frame(self)
        frame.pack(padx=20, pady=10, fill="x")

        ttk.Label(frame, text="Seleccionar algoritmo:").pack(anchor=tk.W)
        self.alg_select = ttk.Combobox(
            frame,
            values=["Cifrado XOR", "Cifrado César", "Cifrado Vigenère",
                    "Cifrado Playfair", "Diffie-Hellman", "RSA"],
            state="readonly"
        )
        self.alg_select.current(0)
        self.alg_select.pack(fill="x", pady=5)

        ttk.Label(frame, text="Texto:").pack(anchor=tk.W)
        self.text_input = ttk.Entry(frame)
        self.text_input.pack(fill="x", pady=5)

        ttk.Label(frame, text="Clave / Parámetro:").pack(anchor=tk.W)
        self.key_input = ttk.Entry(frame)
        self.key_input.pack(fill="x", pady=5)

        btn_frame = ttk.Frame(frame)
        btn_frame.pack(pady=15)

        tb.Button(btn_frame, text="Cifrar", bootstyle=SUCCESS, command=self.encrypt_action).pack(side=tk.LEFT, padx=5)
        tb.Button(btn_frame, text="Descifrar", bootstyle=INFO, command=self.decrypt_action).pack(side=tk.LEFT, padx=5)

        ttk.Label(self, text="Salida:").pack(anchor=tk.W, padx=20)
        self.output = tk.Text(self, height=10, wrap="word")
        self.output.pack(fill="both", padx=20, pady=10)

    def encrypt_action(self):
        algo = self.alg_select.get()
        text = self.text_input.get()
        key = self.key_input.get()
        try:
            if algo == "Cifrado XOR":
                res = xor_cipher(text, key)
            elif algo == "Cifrado César":
                res = caesar_cipher(text, key)
            elif algo == "Cifrado Vigenère":
                res = vigenere_cipher(text, key)
            elif algo == "Cifrado Playfair":
                res = playfair_cipher(text, key)
            elif algo == "Diffie-Hellman":
                p, g, a, A = diffie_hellman_generate()
                res = f"p={p}, g={g}, a={a}, A={A}"
            elif algo == "RSA":
                pub, priv = generate_rsa_keys()
                cipher = rsa_encrypt(text, pub)
                res = f"Cipher: {cipher}\nPublic: {pub}\nPrivate: {priv}"
            else:
                res = "Algoritmo no soportado."
            self.output.delete("1.0", tk.END)
            self.output.insert(tk.END, res)
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def decrypt_action(self):
        algo = self.alg_select.get()
        text = self.text_input.get()
        key = self.key_input.get()
        try:
            if algo == "Cifrado XOR":
                res = xor_cipher(text, key)
            elif algo == "Cifrado César":
                res = caesar_cipher(text, key, decrypt=True)
            elif algo == "Cifrado Vigenère":
                res = vigenere_cipher(text, key, decrypt=True)
            elif algo == "Cifrado Playfair":
                res = playfair_cipher(text, key, decrypt=True)
            elif algo == "RSA":
                res = "Para descifrar RSA, pegá el número cifrado y la clave privada en los campos apropiados."
            else:
                res = "Este algoritmo no admite descifrado directo."
            self.output.delete("1.0", tk.END)
            self.output.insert(tk.END, res)
        except Exception as e:
            messagebox.showerror("Error", str(e))

if __name__ == "__main__":
    app = CryptoStudioApp()
    app.mainloop()
