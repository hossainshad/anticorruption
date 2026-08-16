import os

SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32).hex()

# Database. Override with a persistent path in production (e.g. a mounted disk).
DATABASE = os.environ.get('DATABASE', 'anticorruption.db')

# Session expiry in seconds (30 minutes)
SESSION_LIFETIME = 1800

# Roles
ROLE_ADMIN = 'admin'
ROLE_USER = 'user'