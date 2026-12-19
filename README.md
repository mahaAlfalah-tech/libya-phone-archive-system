# Electronic Archive & Correspondence Management System

A lightweight web application built with **Python (Flask)** for managing electronic archives, incoming/outgoing correspondence, reports, and backups—without heavy frontend frameworks.

## Key Features
- Session-based authentication, role checks, and REST API endpoints (`JSON`) via `app.py`
- Incoming/outgoing correspondence tracking, reports, and in-browser attachment preview (images and PDFs)
- Dual database support via `database.py` and `db_config.json` (**SQL Server** via `pyodbc` with automatic fallback to **SQLite**)
- Password hashing with `werkzeug.security` (`generate_password_hash`, `check_password_hash`)
- Arabic-compatible CSV export (`UTF-8 BOM`) and full JSON/ZIP backup & restore
- Print-ready A4 reporting layout with RTL Arabic support (`Cairo` font)

## Architecture & Tech Stack
- **Backend:** Python, Flask (`3.1.3`), Jinja2 (`templates/`), Werkzeug security, standard library (`csv`, `io`, `zipfile`, `json`, `secrets`, `uuid`), Pillow (`13.0.0`)
- **Database Layer:** Microsoft SQL Server (`ODBC Driver 17 / 18`, `ArchiveDB`) with automatic fallback to SQLite (`archive.db`)
- **Frontend:** HTML5 (`dir="rtl"`), CSS3 (variables, Flexbox, Grid, A4 print rules), Vanilla JS (`ES6+`, `Fetch API`, `async/await`, `FormData`), Font Awesome `6.4.0`, animated SVG
- **Local Runtime:** Virtual environment (`venv`) and Windows launcher (`run.bat`) running on `http://127.0.0.1:5000`

## How to Run Locally
1. Clone or download the repository.
2. Create and activate a virtual environment (`python -m venv venv`).
3. Install dependencies (`pip install -r requirements.txt`).
4. Configure `db_config.json` if using SQL Server, or run directly to use SQLite (`archive.db`).
5. Run `run.bat` (Windows) or start Flask via `python app.py`, then open `http://127.0.0.1:5000`.

## Demo Login Credentials
- **Username:** `admin`
- **Password:** `111`
## Screenshots

| Login | Dashboard |
| :---: | :---: |
| ![Login](login.png) | ![Dashboard](dashboard.png) |

| Reports & Printing | Settings & Backup |
| :---: | :---: |
| ![Reports](reports.png) | ![Settings & Backup](settings-backup.png) |
