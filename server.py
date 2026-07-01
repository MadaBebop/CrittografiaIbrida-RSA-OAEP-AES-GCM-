from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import base64

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Generazione chiavi asimmetriche all'avvio
chiave_privata = rsa.generate_private_key(public_exponent=65537, key_size=2048)
chiave_pubblica = chiave_privata.public_key()

chiave_pubblica_pem = chiave_pubblica.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
).decode('utf-8')

# Variabile globale per salvare temporaneamente la chiave simmetrica scambiata
chiave_aes_condivisa = None


class DatiInizializzazione(BaseModel):
    chiave_cifrata: str

class DatiMessaggio(BaseModel):
    vettore_iv: str
    testo_cifrato: str


@app.get("/api/chiave-pubblica")
def invia_chiave():
    return {"chiave_pubblica": chiave_pubblica_pem}


@app.post("/api/stretta-mano")
def scambia_chiave(dati: DatiInizializzazione):
    global chiave_aes_condivisa
    try:
        byte_cifrati = base64.b64decode(dati.chiave_cifrata)
        
        # Decifratura RSA della chiave di sessione simmetrica
        chiave_aes_condivisa = chiave_privata.decrypt(
            byte_cifrati,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return {"esito": "ok", "info": "Chiave di sessione salvata"}
    except Exception as errore:
        raise HTTPException(status_code=400, detail=f"Errore nello scambio: {str(errore)}")


@app.post("/api/ricevi-messaggio")
def decifra_messaggio(dati: DatiMessaggio):
    global chiave_aes_condivisa
    if not chiave_aes_condivisa:
        raise HTTPException(status_code=400, detail="Manca la sessione attiva. Eseguire prima lo scambio.")
    
    try:
        iv = base64.b64decode(dati.vettore_iv)
        cifrato_con_tag = base64.b64decode(dati.testo_cifrato)
        
        # Estrazione del testo cifrato e del tag finale (gli ultimi 16 byte inseriti dalle Web Crypto API)
        cifrato_puro = cifrato_con_tag[:-16]
        tag_autenticazione = cifrato_con_tag[-16:]
        
        # Configurazione algoritmo simmetrico AES-GCM
        decodificatore = Cipher(
            algorithms.AES(chiave_aes_condivisa),
            modes.GCM(iv, tag_autenticazione),
        ).decryptor()
        
        byte_decifrati = decodificatore.update(cifrato_puro) + decodificatore.finalize()
        testo_chiaro = byte_decifrati.decode('utf-8')
        
        print(f"[LOG SERVER] Ricevuto: {testo_chiaro}")
        return {"esito": "ok", "testo": testo_chiaro}
        
    except Exception as errore:
        raise HTTPException(status_code=400, detail=f"Errore decifratura: {str(errore)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)