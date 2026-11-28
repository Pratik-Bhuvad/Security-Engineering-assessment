"""python -m app"""
import os

import uvicorn

from . import db
from .config import load_catalog, load_policy
from .seed import seed
from .web import create_app


def main() -> None:
    db_path = os.environ.get("APP_DB", "install.db")
    port = int(os.environ.get("PORT", "8000"))
    app = create_app(db_path)
    if not db.list_all(db_path):
        seed(db_path, load_policy(), load_catalog())
    print(f"Dashboard: http://127.0.0.1:{port}")
    uvicorn.run(app, host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
