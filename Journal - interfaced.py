import os
import base64
import tkinter as tk
from tkinter import messagebox, scrolledtext, simpledialog
from datetime import datetime
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import getpass 


USER_HOME = os.path.expanduser('~')

Journal_DIR = os.path.join(USER_HOME, 'Journal.interfaced')
salt_file = os.path.join(Journal_DIR, 'journal.salt')
hint_file = os.path.join(Journal_DIR, 'journal.hint')

if not os.path.exists(Journal_DIR):
    os.makedirs(Journal_DIR)

class JournalApp:
    def __init__(self,root):
        self.root = root
        self.root.title('Journal')
        self.root.geometry('600x500')
        self.root.configure(bg ="#db98b5")

        self.cipher = None
        self.authenticate_user()

    def authenticate_user(self):
        password = simpledialog.askstring('Security', 'Enter password:', show='*')
        if not password:
            self.root.destroy()
            return

        password_bytes = password.encode('utf-8')

        if os.path.exists(salt_file):
            with open(salt_file, 'rb') as f:
                salt = f.read()
        else:
            salt = os.urandom(16)
            with open(salt_file, 'wb') as f:
                f.write(salt)
            messagebox.showinfo('setup', 'password locked in!')

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=2000
        )

        key = base64.urlsafe_b64encode(kdf.derive(password_bytes))
        self.cipher = Fernet(key)

        self.create_main_ui()

    def create_main_ui(self):
        title_label = tk.Label(self.root, text='Journal', font=('Arial', 16, 'bold'), bg="#db98b5", fg="#263C28")

        title_label.pack(pady=10)

        btn_frame = tk.Frame(self.root, bg = '#db98b5')
        btn_frame.pack(pady=5)

        tk.Button(btn_frame, text='New Entry', command=self.save_entry_window, width=15, bg="#44a159", fg='black', font=('Arial', 10, 'bold')).pack(side=tk.LEFT, padx=5)

        tk.Button(btn_frame, text=" Read All", command=self.view_entries, width=15, bg="#5F8B64", fg="black", font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text=" Search", command=self.search_entries, width=15, bg="#3c583e", fg="black", font=("Arial", 10, "bold")).pack(side=tk.LEFT, padx=5)

        self.display_area = scrolledtext.ScrolledText(self.root, width = 70, height = 22, font=('Courier New',11))
        self.display_area.pack(pady=15, padx=15)
        self.display_area.insert(tk.END, 'Welcome! Pick an option to continue')

    def save_entry_window(self):
        write_win = tk.Toplevel(self.root)
        write_win.title('Write new entry')
        write_win.geometry('500x400')

        tk.Label(write_win, text = 'start writing', font=('Arial', 11)).pack(pady=5)
        text_box = scrolledtext.ScrolledText(write_win, width=55, height=18)
        text_box.pack(pady=5)

        def commit_save():
            raw_text = text_box.get('1.0', tk.END).strip()
            if not raw_text:
                messagebox.showwarning('Warning', 'Cannot save empty entry')
                return

            today_str = datetime.now().strftime('%d-%m-%Y')
            timestamp = datetime.now().strftime('%M:%S:%H')
            filepath = os.path.join(Journal_DIR, f'{today_str}.txt')

            full_entry_text = f'\n  Logged at {timestamp} \n' + raw_text + '\n'
            encrypted_data = self.cipher.encrypt(full_entry_text.encode('utf-8'))

            with open(filepath, 'ab') as f:
                f.write(encrypted_data + b'\n Entry_Break \n')

            messagebox.showinfo('Success', 'Entry Saved')
            write_win.destroy()
            self.view_entries()

        tk.Button(write_win, text='Save entry', command=commit_save, bg="#50bfd3", fg="black", font=("Arial", 11, "bold")).pack(pady=10)


    def view_entries(self):
        self.display_area.delete('1.0', tk.END)
        files = sorted([f for f in os.listdir(Journal_DIR) if f.endswith('.txt')])

        if not files:
            self.display_area.insert(tk.END, 'Journal empty :(')
            return

        for filename in files:
            date_label = filename.replace('.txt', '')
            self.display_area.insert(tk.END, f'\n Date: {date_label}\n' + '='*40 +'\n')
            filepath = os.path.join(Journal_DIR, filename)

            with open(filepath, 'rb') as f:
                encrypted_blocks = f.read().split(b'\n Entry_Break \n')

            for block in encrypted_blocks:
                if not block.strip():
                    continue
                try:
                    decrypted_text = self.cipher.decrypt(block).decode('utf-8')
                    self.display_area.insert(tk.END, decrypted_text + '\n')
                except Exception:
                    messagebox.showerror('Error', 'Access denied, invalid password')
                    self.root.destroy()
                    return
    def search_entries(self):
        keyword = simpledialog.askstring('Search', 'Enter keyword:')
        if not keyword:
            return

        self.display_area.delete('1.0', tk.END)
        self.display_area.insert(tk.END, f" Search Results for: '{keyword}'\n" + "="*40 + "\n")
        files = sorted([f for f in os.listdir(Journal_DIR) if f.endswith('.txt')])
        matches = 0

        for filename in files:
            date_label = filename.replace('.txt','')
            filepath = os.path.join(Journal_DIR, filename)

            with open(filepath, 'rb') as f:
                encrypted_blocks = f.read().split(b'\n Entry_Break \n')

            for block in encrypted_blocks:
                if not block.strip():
                    continue
                try:
                    decrypted_text = self.cipher.decrypt(block).decode('utf-8')
                    if keyword.lower() in decrypted_text.lower():
                        matches += 1
                        self.display_area.insert(tk.END, f'Found in [{date_label}]:\n{decrypted_text}\n' +'='*20 + '\n')
                except Exception:
                    messagebox.showerror('Error', 'Incorrect Password')
                    return

        if matches == 0:
            self.display_area.insert(tk.END, f'\n No logs match')

if __name__ == '__main__':
    root = tk.Tk()
    app = JournalApp(root)
    root.mainloop()


                                                 