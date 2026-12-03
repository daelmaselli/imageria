# Imageria: istruzioni per lo sviluppo

- Leggere prima `README.md`: definisce obiettivi, principi di prodotto, funzionalità previste e stato reale. Mantenerlo aggiornato ad ogni modifica significativa; non descrivere come implementate funzioni solo previste.
- Lavorare solo nella directory Imageria salvo istruzioni esplicite diverse. Preservare configurazione attiva, dati, credenziali e immagini dell'utente; non pubblicare, fare push Git, riavviare servizi o modificare sorgenti esterni senza autorizzazione pertinente.
- Imageria orchestra strumenti esistenti, con sorgenti, controlli, build, registry e notifiche indipendenti. Non assumere GitHub, Docker Hub o un repository pubblico come unica destinazione definitiva.
- YAML è la fonte della configurazione, editabile anche a mano; i segreti non vanno nel YAML o nei log. Conservare commenti e rilevare conflitti nelle modifiche dalla dashboard.
- Non confondere CVE, fix disponibili e correzioni verificate: mantenere riferimenti ai risultati, identificare la candidata e distinguere fallimenti da esiti puliti. Una build non implica automaticamente che sia cambiato qualcosa di utile.
- Modalità manuale: presentare modifiche e risultati prima di applicare sorgenti, commit, push Git o pubblicare immagini. L'automazione deve essere esplicita e configurabile per progetto e operazione. Non sostituire né eliminare lavoro locale senza gestire conflitti.
- Considerare il socket Docker, gli script e i Dockerfile come accessi privilegiati. Evitare di esporre credenziali; mantenere chiari i limiti dell'autenticazione HTTP.
- Scrivere test significativi per modifiche a confronto, stato, sicurezza e workflow. Verificare che un errore non venga presentato come successo e non distrugga il riferimento precedente.
- Tracciare ogni sviluppo completato con commit Git distinti e descrittivi in formato Conventional Commits; verificare il contenuto prima di ogni commit. Mantenere esclusi dati, configurazione attiva e credenziali, senza includere modifiche estranee.
