from users.user import User

class Developer(User):
    def __init__(self, username, mail, developer_id):
        super().__init__(username, mail)
        self.developer_id = developer_id

    def show_info(self):
        return f"Nombre: {self.username}, Correo: {self.mail}, ID Desarrollador: {self.developer_id}"

    def export_data(self):
        data = super().export_data()
        data["developer_id"] = self.developer_id
        return data