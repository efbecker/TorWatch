"""Ponto de entrada WSGI para o Gunicorn: gunicorn wsgi:app"""
from torwatch import create_app

app = create_app()
