
from users.user import User

class Client(User):
    def __init__(self, username, mail, client_id):
        super().__init__(username, mail)
        self.client_id = client_id

    def show_info(self):
        return f"Nombre: {self.username}, Correo: {self.mail}, ID Cliente: {self.client_id}"

    def export_data(self):
        data = super().export_data()
        data["client_id"] = self.client_id
        return data