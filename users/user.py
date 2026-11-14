"""
This module defines the User class, which serves as a base class for different types of
users in the system. The User class contains common attributes and methods that are shared
among all user types.
"""

class User:
    """ Class that represents a user in the system """
    def __init__(self, username, mail):
        self.username = username
        self.mail = mail
        self.hash_password = None
        self.private_key = None
        self.public_key = None

    def show_info(self):
        """ Method to display user information """
        return f"Nombre: {self.username}, Correo: {self.mail}"

    def export_data(self):
        """ Method to export user data as a dictionary """
        return {
            "username": self.username,
            "correo": self.mail,
            "hash_password": self.hash_password
        }
