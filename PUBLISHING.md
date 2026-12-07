# Preparazione alla pubblicazione

Questa lista si applica a repository pubblici, rilasci, screenshot, documenti e altri materiali distribuiti fuori dal progetto.

## Dati da tenere privati

Non pubblicare senza autorizzazione esplicita:

- nomi, email, account, password, token, chiavi private o credenziali reali;
- hostname, domini, IP, URL interni o dettagli che identifichino persone, organizzazioni o installazioni;
- configurazione attiva, database, log, inventari, immagini o altri dati dell'utente;
- topologia privata di rete o deployment: porte e binding, mount, volumi, nomi di host e servizi, proxy, percorsi locali e risorse esposte;
- screenshot o mockup derivati da un'installazione reale senza averne controllato il contenuto.

La documentazione dell'architettura del prodotto Imageria può essere pubblica. I dettagli dell'installazione personale dell'utente restano privati. Per la pubblicazione corrente l'utente ha autorizzato il percorso `/root/docker`; questa eccezione non autorizza altri percorsi, host, email o informazioni infrastrutturali.

## Verifiche prima di pubblicare

1. Controllare i file tracciati, quelli nuovi da aggiungere, gli esempi, gli screenshot, le immagini e i metadati incorporati. Verificare che gli esempi siano inventati e che `data/` contenga solo file di esempio tracciati.
2. Controllare tutti i branch e tag da pubblicare, la cronologia dei commit e i metadati author/committer. Una correzione nel file attuale non rimuove informazioni da commit precedenti.
3. Controllare eventuali pull request, release e altri riferimenti remoti. Rimuovere i dati riservati anche da questi riferimenti prima di cambiare visibilità.
4. Usare scansioni automatiche per cercare segreti e dati personali, poi valutare manualmente ogni risultato: valori di test esplicitamente fittizi non sono credenziali reali, ma non devono essere riutilizzati in ambienti attivi.
5. Se una credenziale reale è stata pubblicata, revocarla o ruotarla oltre a ripulire i riferimenti Git. La riscrittura della cronologia cambia gli hash e richiede di aggiornare tutti i branch interessati.
6. Separare la pubblicazione del sorgente dall'esposizione del servizio: l'accesso Docker e l'autenticazione HTTP senza TLS hanno rischi operativi anche se il repository non contiene segreti.

Non fare push, riscrivere la cronologia remota o cambiare la visibilità del repository senza autorizzazione esplicita dell'utente. Non usare `git push --mirror` per aggiornare branch ripuliti: specificare soltanto i branch approvati.
