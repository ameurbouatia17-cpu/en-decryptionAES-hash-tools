import base64
import hashlib
import os
import tkinter as tk
from tkinter import ttk

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16


def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password into a 256-bit key (scrypt is deliberately slow)."""
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def encrypt(text: str, password: str) -> str:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    cipher = AESGCM(derive_key(password, salt))
    data = cipher.encrypt(nonce, text.encode("utf-8"), None)
    return base64.b64encode(salt + nonce + data).decode("ascii")


def decrypt(token: str, password: str) -> str:
    raw = base64.b64decode("".join(token.split()), validate=True)
    if len(raw) < SALT_LEN + NONCE_LEN + TAG_LEN:
        raise ValueError("Ciphertext is too short")
    salt = raw[:SALT_LEN]
    nonce = raw[SALT_LEN:SALT_LEN + NONCE_LEN]
    data = raw[SALT_LEN + NONCE_LEN:]
    cipher = AESGCM(derive_key(password, salt))
    return cipher.decrypt(nonce, data, None).decode("utf-8")


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AES-256 Tool")
        self.geometry("640x520")
        self.minsize(520, 460)
        frame = ttk.Frame(self, padding=14)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="Password").pack(anchor="w")
        self.password = ttk.Entry(frame, show="•")
        self.password.pack(fill="x")
        self.show = tk.BooleanVar()
        ttk.Checkbutton(frame, text="Show", variable=self.show,
                        command=self.toggle).pack(anchor="w", pady=(2, 8))

        ttk.Label(frame, text="Input").pack(anchor="w")
        self.input = tk.Text(frame, height=7, wrap="word", undo=True)
        self.input.pack(fill="both", expand=True)

        bar = ttk.Frame(frame)
        bar.pack(fill="x", pady=8)
        for label, action in (("Encrypt", self.do_encrypt),
                              ("Decrypt", self.do_decrypt),
                              ("SHA-256", self.do_hash),
                              ("Clear", self.clear)):
            ttk.Button(bar, text=label, command=action).pack(
                side="left", expand=True, fill="x", padx=2)

        ttk.Label(frame, text="Result").pack(anchor="w")
        self.output = tk.Text(frame, height=7, wrap="char")
        self.output.pack(fill="both", expand=True)

        bottom = ttk.Frame(frame)
        bottom.pack(fill="x", pady=(8, 0))
        ttk.Button(bottom, text="Copy", command=self.copy).pack(side="left")
        ttk.Button(bottom, text="Result → Input", command=self.move).pack(
            side="left", padx=6)
        self.status = ttk.Label(bottom, text="")
        self.status.pack(side="right")

    def toggle(self):
        self.password.config(show="" if self.show.get() else "•")

    def text(self):
        return self.input.get("1.0", "end-1c")

    def result(self, value, message):
        self.output.delete("1.0", "end")
        self.output.insert("1.0", value)
        self.status.config(text=message)

    def ready(self, need_password=True):
        if not self.text():
            self.result("", "Enter some text first")
        elif need_password and not self.password.get():
            self.result("", "Enter a password")
        else:
            return True
        return False

    def do_encrypt(self):
        if not self.ready():
            return
        if len(self.password.get()) < 8:
            self.result("", "Use at least 8 characters")
            return
        self.result(encrypt(self.text(), self.password.get()), "Encrypted")

    def do_decrypt(self):
        if not self.ready():
            return
        try:
            self.result(decrypt(self.text(), self.password.get()), "Decrypted")
        except InvalidTag:
            self.result("", "Wrong password or modified data")
        except ValueError:
            self.result("", "This is not a valid ciphertext")

    def do_hash(self):
        if self.ready(need_password=False):
            self.result(sha256(self.text()), "Hash (not reversible)")

    def copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.output.get("1.0", "end-1c"))
        self.status.config(text="Copied")

    def move(self):
        value = self.output.get("1.0", "end-1c")
        self.input.delete("1.0", "end")
        self.input.insert("1.0", value)
        self.result("", "")

    def clear(self):
        self.input.delete("1.0", "end")
        self.password.delete(0, "end")
        self.result("", "")


if __name__ == "__main__":
    App().mainloop()