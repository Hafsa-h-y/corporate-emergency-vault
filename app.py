import os
import sys
import importlib.util

BACKEND_DIR = os.path.join(os.path.dirname(__file__), "backend")
sys.path.insert(0, os.path.abspath(BACKEND_DIR))

APP_PATH = os.path.join(BACKEND_DIR, "app.py")
SPEC = importlib.util.spec_from_file_location("corporate_emergency_app", APP_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
app = MODULE.app
