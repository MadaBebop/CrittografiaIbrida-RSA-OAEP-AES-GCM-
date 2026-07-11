# Progetto Crittografia Ibrida (RSA-OAEP + AES-GCM)
### PoC di Sicurezza Informatica e Protezione dei Dati in Transito

Questo progetto costituisce una **Proof of Concept** minimale, pulita e autocontenuta per illustrare l'architettura della Crittografia Ibrida, lo standard industriale impiegato nei protocolli moderni come TLS/HTTPS per coniugare la sicurezza degli algoritmi asimmetrici con l'efficienza di quelli simmetrici.

---

## 1. Architettura del Flusso
Il sistema simula la classica Handshake divisa in due fasi distinte:

1. **Scambio della Chiave (Asimmetrico - RSA-OAEP 2048-bit):** Il server genera le chiavi all'avvio ed espone la chiave pubblica. Il client la preleva e la usa per cifrare una chiave di sessione effimera (AES a 256 bit) generata in modo sicuro nel browser tramite *CSPRNG*.

2. **Cifratura dei Dati (Simmetrico - AES-GCM 256-bit):** Una volta condivisa la chiave, le comunicazioni successive avvengono tramite l'algoritmo AES in modalità *Galois/Counter Mode*, garantendo non solo la riservatezza del messaggio, ma anche l'integrità e l'autenticazione del payload (grazie al tag di autenticazione a 16 byte integrato).

---

## 2. Prerequisiti e Stack Tecnologico
* **Backend:** Python 3.13+ (Framework: FastAPI, Libreria crittografica: `cryptography`).
* **Frontend:** HTML5 / JavaScript standard (Nativo, sfrutta le **Web Crypto API** dell'ambiente `window.crypto.subtle`). Nessuna dipendenza `npm` o build-step richiesta.

---

## 3. Istruzioni per il Deployment Locale

### Passo 1: Installazione delle dipendenze del Server
Aprire il terminale o PowerShell all'interno della cartella del progetto ed eseguire:

```bash
pip install fastapi uvicorn cryptography
```

### Passo 2: Avvio del Backend

Lanciare il server di sviluppo tramite Uvicorn:

```bash
python server.py
```

Il server si posizionerà correttamente in ascolto all'indirizzo: http://127.0.0.1:8000.

### Passo 3: Esecuzione del Client

Il frontend non necessita di un server web dedicato. È sufficiente fare doppio clic sul file index.html per aprirlo direttamente all'interno di un qualsiasi browser moderno (Chrome, Firefox etc.).

## 4. Guida al Testing dell'Applicativo (Flusso Guidato)

Una volta aperta l'interfaccia nel browser, seguire i passaggi sequenziali indicati per verificare lo stato della memoria e dei log di transito:

    - Cliccare sull'Avvio stretta di mano :

        Il client interroga l'endpoint /api/key per ottenere la chiave pubblica RSA.

        Genera localmente la chiave simmetrica AES.

        Cifra la chiave AES con RSA e la invia tramite POST all'endpoint /api/handshake.

        Il server decifra il segreto memorizzandolo temporaneamente per la sessione corrente.

    - Inviare un Messaggio Cifrato:

        Digitare un testo a scelta all'interno del campo di input.

        Cliccare su invia messaggio cifrato.

        Il browser genera un vettore di inizializzazione casuale di 12 byte e cifra il testo con AES-GCM, inviando il payload all'endpoint /api/message.

        Il server valida il tag, decifra il contenuto e stampa la stringa in chiaro sul proprio terminale.


## 5. Struttura dei File del Progetto

    server.py: Contiene l'istanza FastAPI, la gestione dello stato della sessione e le primitive crittografiche lato server (cryptography.hazmat).

    index.html: Contiene l'interfaccia di log e l'implementazione asincrona JavaScript delle Web Crypto API per le operazioni client-side.

    userManual.md: Questo documento di configurazione.
