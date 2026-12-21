"""Configuration commune : les modules du projet s'importent "a plat" depuis leurs dossiers."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for folder in ("", "collector", "vulnerability", "agent"):
    path = str(ROOT / folder)
    if path not in sys.path:
        sys.path.insert(0, path)

# Les tests de l'API tournent sans connexion ; tests/test_auth.py reactive l'authentification.
os.environ["SENTINELPATH_AUTH"] = "disabled"
# ignore le fichier de configuration local du developpeur (~/.sentinelpath/auth.json)
os.environ["SENTINELPATH_CONFIG"] = os.path.join(os.path.dirname(__file__), "no-such-auth.json")
