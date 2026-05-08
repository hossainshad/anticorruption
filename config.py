import os

# Flask secret key for session management
SECRET_KEY = os.urandom(32).hex()

# Database
DATABASE = 'anticorruption.db'

# Session expiry in seconds (30 minutes)
SESSION_LIFETIME = 1800

# Roles
ROLE_ADMIN = 'admin'
ROLE_USER = 'user'
