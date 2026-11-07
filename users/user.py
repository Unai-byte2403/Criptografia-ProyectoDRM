

class User:
    def __init__(self, username, mail):
        self.username = username
        self.mail = mail
        self.hash_password = None
        self.private_key = None
        self.public_key = None

    def show_info(self):
        return f"Nombre: {self.nombre}, Correo: {self.correo}"

    def export_data(self):
        return {
            "username": self.username,
            "correo": self.correo,
            "hash_password": self.hash_password
        }