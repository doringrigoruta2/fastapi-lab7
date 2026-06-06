import os
import sqlite3
from fastapi import FastAPI
from dotenv import load_dotenv

load_dotenv()

app = FastAPI()

# Configurare cale bază de date conform Cerinței B din laborator
DATABASE_PATH = os.environ.get("DATABASE_PATH", "/tmp/sarcini.db")

def obtine_conexiune_db():
    conexiune = sqlite3.connect(DATABASE_PATH)
    conexiune.row_factory = sqlite3.Row
    
    # Auto-creare tabele în caz că directorul /tmp din Vercel Serverless se resetează
    cursor = conexiune.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS utilizatori (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            parola_hash TEXT NOT NULL
        );
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS sarcini (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            utilizator_id INTEGER NOT NULL,
            titlu TEXT NOT NULL,
            descriere TEXT,
            finalizata INTEGER DEFAULT 0,
            FOREIGN KEY(utilizator_id) REFERENCES utilizatori(id)
        );
    """)
    conexiune.commit()
    return conexiune


# =====================================================================
# PĂSTREAZĂ AICI TOATE ENDPOINT-URILE TALE DIN LABORATOARELE ANTERIOARE
# (Rutele /inregistrare, /autentificare, /sarcini etc.)
# =====================================================================


# Endpoint-ul de Health Check (Extindere opțională / Bonus)
@app.get("/healthz")
def health_check():
    return {"status": "ok"}

# NOTĂ: Linia cu app.mount(...) de la final a fost eliminată complet. 
# Rutarea fișierelor statice HTML este controlată acum de Vercel prin vercel.json.
