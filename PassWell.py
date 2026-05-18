import customtkinter as ctk
from tkinter import ttk
import json
import os
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


def bind_entry_ctrl_events(entry):
    def handle_ctrl_a(event):
        entry.select_range(0, 'end')
        entry.icursor('end')
        return 'break'

    def handle_ctrl_c(event):
        try:
            selected_text = entry.selection_get()
            if selected_text:
                entry.clipboard_clear()
                entry.clipboard_append(selected_text)
        except:
            pass
        return 'break'

    def handle_ctrl_v(event):
        try:
            text = entry.clipboard_get()
            if entry.selection_present():
                entry.delete('sel.first', 'sel.last')
            entry.insert('insert', text)
        except:
            pass
        return 'break'

    def handle_ctrl_x(event):
        try:
            selected_text = entry.selection_get()
            if selected_text:
                entry.clipboard_clear()
                entry.clipboard_append(selected_text)
                entry.delete('sel.first', 'sel.last')
        except:
            pass
        return 'break'

    entry.bind('<Control-a>', handle_ctrl_a)
    entry.bind('<Control-A>', handle_ctrl_a)
    entry.bind('<Control-c>', handle_ctrl_c)
    entry.bind('<Control-C>', handle_ctrl_c)
    entry.bind('<Control-v>', handle_ctrl_v)
    entry.bind('<Control-V>', handle_ctrl_v)
    entry.bind('<Control-x>', handle_ctrl_x)
    entry.bind('<Control-X>', handle_ctrl_x)


class PasswordManager:
    def __init__(self):
        self.users = {}
        self.current_user = None
        self.master_key = None
        self.data_file = "passwell_data.json"
        self.passwords = {}

    def derive_key(self, password: str) -> bytes:
        salt = b'salt_for_passwell_2026_unique_per_user'
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)
        return base64.urlsafe_b64encode(kdf.derive(password.encode()))

    def load_users(self):
        if os.path.exists(self.data_file):
            try:
                with open(self.data_file, 'r') as f:
                    self.users = json.load(f).get('users', {})
            except:
                pass

    def save_users(self):
        with open(self.data_file, 'w') as f:
            json.dump({'users': self.users}, f)

    def load_data(self):
        user_data_file = f"{self.current_user}_passwords.enc"
        self.passwords = {}
        if not os.path.exists(user_data_file):
            return
        try:
            with open(user_data_file, 'rb') as f:
                data = f.read().strip()
                if not data:
                    return
                fernet = Fernet(self.master_key)
                decrypted = fernet.decrypt(data)
                self.passwords = json.loads(decrypted.decode('utf-8'))
        except (InvalidToken, json.JSONDecodeError, UnicodeDecodeError):
            raise InvalidToken("Invalid master password or corrupted data")

    def save_data(self):
        user_data_file = f"{self.current_user}_passwords.enc"
        fernet = Fernet(self.master_key)
        json_str = json.dumps(self.passwords).encode('utf-8')
        with open(user_data_file, 'wb') as f:
            f.write(fernet.encrypt(json_str))

    def delete_user_data(self):
        user_data_file = f"{self.current_user}_passwords.enc"
        if os.path.exists(user_data_file):
            os.remove(user_data_file)
        if self.current_user in self.users:
            del self.users[self.current_user]
        self.save_users()

    def add_password(self, site, username, password):
        self.passwords[site] = {'username': username, 'password': password}
        self.save_data()

    def delete_password(self, site):
        if site in self.passwords:
            del self.passwords[site]
            self.save_data()

    def generate_password(self, length=16):
        import secrets
        import string
        chars = string.ascii_letters + string.digits + "!@#$%^&*"
        return ''.join(secrets.choice(chars) for _ in range(length))


class LoginWindow(ctk.CTkToplevel):
    def __init__(self, parent):
        super().__init__(parent)
        self.title("PassWell - Вход/Регистрация")
        self.geometry("420x350")
        self.main_app = parent
        self.manager = parent.manager
        self.manager.load_users()
        self.status_label = None
        self.create_widgets()

    def create_widgets(self):
        ctk.CTkLabel(self, text="PassWell", font=ctk.CTkFont(size=28, weight="bold")).pack(pady=30)

        self.username_var = ctk.StringVar()
        entry_user = ctk.CTkEntry(self, textvariable=self.username_var, placeholder_text="Имя пользователя", width=350)
        entry_user.pack(pady=10)
        bind_entry_ctrl_events(entry_user)

        self.password_var = ctk.StringVar()
        entry_pass = ctk.CTkEntry(self, textvariable=self.password_var, placeholder_text="Мастер-пароль", show="*", width=350)
        entry_pass.pack(pady=10)
        bind_entry_ctrl_events(entry_pass)

        ctk.CTkButton(self, text="Войти", command=self.login, width=350, height=35).pack(pady=15)
        ctk.CTkButton(self, text="Новый пользователь", command=self.register, width=350, height=35).pack(pady=5)

    def show_status(self, text, color="orange"):
        if self.status_label:
            self.status_label.destroy()
        self.status_label = ctk.CTkLabel(self, text=text, text_color=color, font=ctk.CTkFont(size=14))
        self.status_label.pack(pady=10)

    def clear_status(self):
        if self.status_label:
            self.status_label.destroy()
            self.status_label = None

    def login(self):
        self.clear_status()
        username = self.username_var.get().strip()
        password = self.password_var.get()
        if not username or not password:
            return self.show_status("Заполните все поля!", "red")
        if username not in self.manager.users:
            return self.show_status("Пользователь не найден! Зарегистрируйтесь.", "red")
        key = self.manager.derive_key(password)
        self.manager.master_key = key
        self.manager.current_user = username
        try:
            self.manager.load_data()
            self.destroy()
            self.main_app.deiconify()
            self.main_app.refresh_list()
        except InvalidToken:
            self.show_status("Неверный мастер-пароль!", "red")
        except:
            self.show_status("Ошибка загрузки данных!", "red")

    def register(self):
        self.clear_status()
        username = self.username_var.get().strip()
        password = self.password_var.get()
        if not username or not password:
            return self.show_status("Заполните все поля!", "red")
        if username in self.manager.users:
            return self.show_status("Пользователь уже существует!", "red")
        key = self.manager.derive_key(password)
        self.manager.users[username] = True
        self.manager.save_users()
        self.manager.master_key = key
        self.manager.current_user = username
        self.manager.passwords = {}
        self.manager.save_data()
        self.show_status("Регистрация успешна! Теперь войдите.", "green")


class MainWindow(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PassWell - Хранилище паролей")
        self.geometry("1200x850")
        self.manager = PasswordManager()
        self.withdraw()
        self.password_visible = {}
        self.create_main_ui()
        self.show_login()

    def create_main_ui(self):
        style = ttk.Style()
        style.theme_use('default')
        style.configure("Treeview", font=("Segoe UI", 11), rowheight=25)
        style.configure("Treeview.Heading", font=("Segoe UI", 12, "bold"))
        style.map("Treeview", background=[("selected", "#1f538d")])

        ctk.CTkLabel(self, text="PassWell — Ваше хранилище паролей", font=ctk.CTkFont(size=24, weight="bold")).pack(pady=20)

        list_frame = ctk.CTkFrame(self)
        list_frame.pack(fill="both", expand=True, padx=15, pady=10)
        self.tree_frame = ctk.CTkScrollableFrame(list_frame)
        self.tree_frame.pack(fill="both", expand=True, padx=10, pady=10)

        columns = ("Сайт", "Логин", "Пароль")
        self.tree = ttk.Treeview(self.tree_frame, columns=columns, show="headings", height=20)
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=350)
        self.tree.bind("<Double-1>", self.toggle_password)
        self.tree.bind("<Control-c>", self.copy_selected_password)
        self.tree.bind("<Control-C>", self.copy_selected_password)
        self.tree.pack(fill="both", expand=True, padx=5, pady=5)

        btn_frame = ctk.CTkFrame(self)
        btn_frame.pack(fill="x", padx=15, pady=(0, 15))
        self.search_var = ctk.StringVar()
        search_entry = ctk.CTkEntry(btn_frame, textvariable=self.search_var, placeholder_text="Поиск по сайту/логину...")
        search_entry.pack(side="left", padx=(10, 5), pady=12, fill="x", expand=True)
        bind_entry_ctrl_events(search_entry)

        ctk.CTkButton(btn_frame, text="Поиск", command=self.search, width=70, height=35).pack(side="left", padx=5, pady=12)
        ctk.CTkButton(btn_frame, text="Обновить", command=self.refresh_list, width=90, height=35).pack(side="left", padx=5, pady=12)
        ctk.CTkButton(btn_frame, text="Добавить", command=self.add_dialog, width=90, height=35).pack(side="left", padx=5, pady=12)
        ctk.CTkButton(btn_frame, text="Генератор", command=self.generate_dialog, width=100, height=35).pack(side="left", padx=5, pady=12)
        ctk.CTkButton(btn_frame, text="Удалить пароль", command=self.delete_dialog, width=120, height=35, fg_color="#dc3545").pack(side="left", padx=5, pady=12)
        ctk.CTkButton(btn_frame, text="Удалить аккаунт", command=self.delete_account_dialog, width=130, height=35, fg_color="#dc3545").pack(side="left", padx=5, pady=12)
        ctk.CTkButton(btn_frame, text="Выход", command=self.logout, fg_color="red", width=90, height=35).pack(side="right", padx=10, pady=12)

    def refresh_list(self):
        self.tree.delete(*self.tree.get_children())
        self.password_visible.clear()
        for site, data in self.manager.passwords.items():
            self.tree.insert("", "end", values=(site, data['username'], "******"))
            self.password_visible[site] = False

    def toggle_password(self, event):
        try:
            selection = self.tree.selection()
            if len(selection) != 1:
                return
            item = selection[0]
            values = self.tree.item(item, "values")
            if len(values) != 3:
                return
            site = values[0]
            if site not in self.password_visible or site not in self.manager.passwords:
                return
            self.password_visible[site] = not self.password_visible[site]
            data = self.manager.passwords[site]
            password = data['password'] if self.password_visible[site] else "******"
            self.tree.item(item, values=(site, data['username'], password))
        except:
            pass

    def copy_selected_password(self, event=None):
        selection = self.tree.selection()
        if not selection:
            return "break"
        item = selection[0]
        values = self.tree.item(item, "values")
        if not values or len(values) != 3:
            return "break"
        site = values[0]
        username = values[1]
        real_password = self.manager.passwords.get(site, {}).get('password', '')
        copy_text = f"Сайт: {site}\nЛогин: {username}\nПароль: {real_password}"
        self.clipboard_clear()
        self.clipboard_append(copy_text)
        return "break"

    def search(self):
        query = self.search_var.get().lower()
        self.tree.delete(*self.tree.get_children())
        self.password_visible.clear()
        for site in self.manager.passwords:
            data = self.manager.passwords[site]
            if query in site.lower() or query in data['username'].lower():
                self.tree.insert("", "end", values=(site, data['username'], "******"))
                self.password_visible[site] = False

    def add_dialog(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title("Добавить пароль")
        dialog.geometry("540x490")
        dialog.resizable(False, False)

        ctk.CTkLabel(dialog, text="Добавить новый пароль", font=ctk.CTkFont(size=24, weight="bold")).pack(pady=20)

        input_frame = ctk.CTkFrame(dialog)
        input_frame.pack(pady=10, padx=30, fill="x")

        ctk.CTkLabel(input_frame, text="Сайт/Сервис:", font=ctk.CTkFont(size=14, weight="bold")).pack(pady=(15, 5), anchor="w")

        site_var = ctk.StringVar()
        entry_site = ctk.CTkEntry(input_frame, textvariable=site_var, width=460, height=35, placeholder_text="example.com")
        entry_site.pack(pady=5, anchor="w")
        bind_entry_ctrl_events(entry_site)

        ctk.CTkLabel(input_frame, text="Логин:", font=ctk.CTkFont(size=14, weight="bold")).pack(pady=(15, 5), anchor="w")

        user_var = ctk.StringVar()
        entry_user = ctk.CTkEntry(input_frame, textvariable=user_var, width=460, height=35, placeholder_text="your_username")
        entry_user.pack(pady=5, anchor="w")
        bind_entry_ctrl_events(entry_user)

        label_frame = ctk.CTkFrame(input_frame, fg_color="transparent", height=35)
        label_frame.pack(fill="x", pady=(15, 5), anchor="w")
        label_frame.grid_propagate(False)
        ctk.CTkLabel(label_frame, text="Пароль:", font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=0, pady=0)

        frame_pass = ctk.CTkFrame(input_frame, fg_color="transparent")
        frame_pass.pack(fill="x", pady=(0, 0))

        pass_var = ctk.StringVar()
        entry_pass = ctk.CTkEntry(frame_pass, textvariable=pass_var, width=320, height=35, show="*", placeholder_text="your_password")
        entry_pass.pack(side="left", padx=(0, 5), pady=0)
        bind_entry_ctrl_events(entry_pass)

        def paste_password():
            try:
                text = dialog.tk.call('clipboard', 'get')
                if text:
                    current = pass_var.get()
                    pass_var.set(current + text)
            except:
                pass

        btn_paste = ctk.CTkButton(frame_pass, text="Вставить", command=paste_password, width=100, height=35, font=ctk.CTkFont(size=12))
        btn_paste.pack(side="left", padx=(5, 0), pady=0)

        btn_frame = ctk.CTkFrame(dialog)
        btn_frame.pack(pady=20, fill="x", padx=30)

        def save():
            site = site_var.get().strip()
            user = user_var.get().strip()
            pwd = pass_var.get().strip()
            if site and user and pwd:
                self.manager.add_password(site, user, pwd)
                self.refresh_list()
                dialog.destroy()
            else:
                for child in btn_frame.winfo_children():
                    if "ошиб" in child.cget("text").lower():
                        child.destroy()
                error_label = ctk.CTkLabel(btn_frame, text="Заполните ВСЕ поля!", text_color="red", font=ctk.CTkFont(size=14))
                error_label.pack()

        save_btn = ctk.CTkButton(btn_frame, text="СОХРАНИТЬ ПАРОЛЬ", command=save, width=460, height=50,
                                 font=ctk.CTkFont(size=18, weight="bold"), fg_color="#28a745",
                                 hover_color="#218838", text_color="white")
        save_btn.pack(pady=10)

        entry_site.focus_set()

    def delete_dialog(self):
        selection = self.tree.selection()
        if len(selection) != 1:
            return
        item = selection[0]
        values = self.tree.item(item, "values")
        site = values[0]

        dialog = ctk.CTkToplevel(self)
        dialog.title("Удалить пароль")
        dialog.geometry("450x200")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        ctk.CTkLabel(dialog, text=f"Удалить пароль для '{site}'?", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=30)

        btn_frame = ctk.CTkFrame(dialog)
        btn_frame.pack(pady=30)

        def confirm_delete():
            self.manager.delete_password(site)
            dialog.destroy()
            self.refresh_list()

        ctk.CTkButton(btn_frame, text="ДА, УДАЛИТЬ", command=confirm_delete,
                      width=180, height=45, fg_color="#dc3545", font=ctk.CTkFont(size=16, weight="bold")).pack(side="left", padx=15)
        ctk.CTkButton(btn_frame, text="Отмена", command=dialog.destroy, width=180, height=45).pack(side="right", padx=15)

    def delete_account_dialog(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title("Удалить аккаунт")
        dialog.geometry("450x250")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        ctk.CTkLabel(dialog, text=f"Удалить аккаунт '{self.manager.current_user}'?", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=30)
        ctk.CTkLabel(dialog, text="Все пароли будут потеряны навсегда!", font=ctk.CTkFont(size=14), text_color="red").pack(pady=10)

        btn_frame = ctk.CTkFrame(dialog)
        btn_frame.pack(pady=30)

        def confirm_delete():
            self.manager.delete_user_data()
            dialog.destroy()
            self.logout()

        ctk.CTkButton(btn_frame, text="ДА, УДАЛИТЬ", command=confirm_delete, width=180, height=45, fg_color="#dc3545", font=ctk.CTkFont(size=16, weight="bold")).pack(side="left", padx=15)
        ctk.CTkButton(btn_frame, text="Отмена", command=dialog.destroy, width=180, height=45).pack(side="right", padx=15)

    def generate_dialog(self):
        dialog = ctk.CTkToplevel(self)
        dialog.title("Генератор паролей")
        dialog.geometry("420x380")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        ctk.CTkLabel(dialog, text="Сгенерировать сильный пароль", font=ctk.CTkFont(size=20, weight="bold")).pack(pady=25)

        length_frame = ctk.CTkFrame(dialog)
        length_frame.pack(pady=10)
        ctk.CTkLabel(length_frame, text="Длина пароля:", font=ctk.CTkFont(size=14, weight="bold")).pack(side="left", padx=15)
        length_var = ctk.IntVar(value=16)
        entry_len = ctk.CTkEntry(length_frame, textvariable=length_var, width=80, justify="center")
        entry_len.pack(side="right", padx=15)
        bind_entry_ctrl_events(entry_len)

        gen_label = ctk.CTkLabel(dialog, text="Нажмите кнопку для генерации", font=ctk.CTkFont(size=16, weight="bold"),
                                 height=60, fg_color="#2b2b2b", corner_radius=10, text_color="white", anchor="center")
        gen_label.pack(pady=25, padx=30, fill="x")

        btn_frame = ctk.CTkFrame(dialog)
        btn_frame.pack(pady=20, padx=30, fill="x")

        def generate():
            try:
                length = length_var.get()
                if 8 <= length <= 128:
                    pwd = self.manager.generate_password(length)
                    gen_label.configure(text=pwd, text_color="white")
                else:
                    gen_label.configure(text="Длина должна быть 8-128 символов!", text_color="red")
            except ValueError:
                gen_label.configure(text="Введите целое число!", text_color="red")

        def copy_pwd():
            pwd = gen_label.cget("text")
            if len(pwd) > 10 and "Нажмите" not in pwd:
                self.clipboard_clear()
                self.clipboard_append(pwd)
                copy_label = ctk.CTkLabel(btn_frame, text="Скопировано в буфер!", text_color="green", font=ctk.CTkFont(size=14))
                copy_label.pack(pady=5)
                dialog.after(2000, copy_label.destroy)
            else:
                ctk.CTkLabel(btn_frame, text="Сначала сгенерируйте пароль!", text_color="red", font=ctk.CTkFont(size=14)).pack(pady=5)

        ctk.CTkButton(btn_frame, text="Сгенерировать", command=generate, width=180, height=45, font=ctk.CTkFont(size=14)).pack(side="left", padx=10, pady=15)
        ctk.CTkButton(btn_frame, text="Скопировать", command=copy_pwd, width=180, height=45, font=ctk.CTkFont(size=14)).pack(side="right", padx=10, pady=15)

        entry_len.focus_set()

    def logout(self):
        self.withdraw()
        self.manager.current_user = None
        self.manager.master_key = None
        self.show_login()

    def show_login(self):
        self.login_window = LoginWindow(self)


if __name__ == "__main__":
    app = MainWindow()
    app.mainloop()