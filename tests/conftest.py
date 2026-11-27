import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
os.environ["VAULT_DB"] = os.path.join(tempfile.mkdtemp(), "test.db")
