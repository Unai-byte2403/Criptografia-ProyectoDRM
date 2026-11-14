from users.user import User
from packages.package import Package

class Developer(User):
    def __init__(self, username, mail, developer_id):
        super().__init__(username, mail)
        self.developer_id = developer_id
        self.programs : list[Package] = []  # Lista para almacenar los programas del desarrollador

    def show_info(self):
        return f"Nombre: {self.username}, Correo: {self.mail}, ID Desarrollador: {self.developer_id}"

    def export_data(self):
        data = super().export_data()
        data["developer_id"] = self.developer_id
        return data

    def add_program(self, name, binary_data):
        program = Package(name)
        encrypted_binary, key = program._encrypt_binary(binary_data)
        program.encrypted_binary = encrypted_binary
        self.programs.append(program)
        return program, key
