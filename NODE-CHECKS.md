# Controlli delle immagini Compose

Questo documento descrive i controlli del nodo locale, il significato dei colori e i loro limiti. I controlli sono in sola lettura: Imageria non esegue pull, build, aggiornamenti o riavvii.

## Flusso

```mermaid
flowchart TD
    A[Container Compose ancora presente in Docker] --> B{Immagine runtime disponibile?}
    B --> D[Confronta ID runtime e riferimento Compose]
    D --> E{Origine confermata?}
    E -- registry --> F[endoflife.date: ciclo e data di fine supporto]
    F --> G[Skopeo: digest registry contro immagine runtime]
    G --> H[Renovate: possibili tag alternativi in Compose]
    E -- build locale --> I[endoflife.date: FROM e COPY --from esterni]
    I --> J[Renovate: Dockerfile e dipendenze dichiarate]
    J --> K[Skopeo: tag FROM e COPY --from contro copie locali]
    K --> L[Docker/Skopeo: provenienza e materiali, separati dal controllo --pull]
    E -- incerta --> M[Controlli di origine incompleti: grigio]
    F --> N{Fine supporto passata?}
    I --> N
    N -- sì --> O[Rosso: passare a una release supportata]
    N -- no --> P{Pull o rebuild necessari?}
    G --> P
    K --> P
    L --> P
    P -- sì --> Q[Giallo: aggiornare immagine o ricostruire]
    P -- no e verifiche affidabili --> R[Verde: nessuna azione richiesta]
    P -- confronto incompleto --> S[Grigio]
    T[Trivy manuale: pulsante stack o globale] -.-> U[Conteggio CVE separato; non cambia il colore]
```

## Controlli per origine

| Caso | Controllo | Componente | Cosa dimostra e cosa suggerisce |
| --- | --- | --- | --- |
| Immagine da registry | Identità dell'immagine, confronto del digest della piattaforma con il tag attuale | Docker Engine e Skopeo | Se il tag punta a un'immagine diversa, c'è una pull disponibile: pull e ricrea il servizio, poi ripeti la scansione. Non dimostra che la pull risolva le CVE. |
| Immagine da registry | Ciclo di rilascio e supporto del tag | endoflife.date | Se è pubblicata una data EOL, una data futura è supportata e una passata è fuori supporto. Se manca, `isEol=true` indica il ciclo EOL, mentre `isMaintained` indica se resta un qualsiasi livello di supporto, anche esteso. Un ciclo non più mantenuto è fuori supporto; flag insufficienti restano non verificati. Se esiste un ciclo più nuovo mantenuto, Imageria lo propone come pista da verificare, non come tag Docker già convalidato. |
| Immagine da registry | Ricerca di tag alternativi dichiarati nel Compose | Renovate | Mostra proposte non applicate. Una proposta è un invito alla revisione, non prova che il tag attuale sia scaduto o incompatibile. Se Compose non è leggibile, può essere analizzato il riferimento in esecuzione, ma non viene identificato il file da cambiare. |
| Build locale | Analisi di `FROM` e delle dipendenze versionate del Dockerfile | Renovate | Cerca versioni o tag alternativi; non modifica il Dockerfile. Avvisi o dipendenze non valutate rendono incompleta questa analisi, ma non annullano un confronto Skopeo riuscito delle sorgenti immagine. |
| Build locale | Confronto del tag di ogni `FROM` esterno con l'immagine locale per piattaforma | Skopeo e Docker Engine | Se il digest di configurazione remoto differisce dall'ID locale, consiglia la build con `--pull`. Se manca una copia locale, la build scarica il riferimento. Un argomento, piattaforma o riferimento non risolto resta non verificato. |
| Build locale | Confronto di immagini esterne in `COPY --from=<immagine>` e contesti Compose `docker-image://` | Skopeo e Docker Engine | Usa lo stesso confronto per piattaforma del `FROM`. Alias di stage e contesti locali sono esclusi perché non sono tag di immagini registry. Variabili non risolte restano incomplete. |
| Build locale | Ciclo di rilascio e supporto di ogni `FROM` e `COPY --from` esterno | endoflife.date | Tutte le sorgenti esterne devono avere una data o flag espliciti che confermino il supporto. Basta una data passata o un ciclo non mantenuto per segnalare rosso; i cicli più nuovi mantenuti sono mostrati come possibili alternative da verificare. |
| Build locale | Materiali registrati nella provenienza dell'immagine | Docker Engine e Skopeo | Seleziona attestazioni legate al manifest del container e confronta i digest dichiarati. Un confronto di layer può suggerire una base probabile, ma non la prova. Questa evidenza non sostituisce il controllo che determina se la prossima build deve usare `--pull`. |
| Entrambi | Vulnerabilità dell'immagine runtime o del filesystem del container | Trivy, avviato manualmente per stack o globalmente | Il controllo CVE è separato dai controlli che assegnano il colore. Se l'immagine non è più locale, può essere esportato il filesystem del container; i volumi montati sono esclusi e il risultato non rappresenta più i layer originali. |

Docker consente a `COPY --from` di indicare uno stage, un contesto nominato o un'immagine; per i contesti nominati Compose può usare anche una sorgente `docker-image://`. Imageria controlla le sorgenti immagine letterali e quelle Compose esplicitamente definite come immagini. I contesti filesystem/Git e gli altri input non immagine non sono controlli di tag registry. Vedi la [specifica Dockerfile](https://docs.docker.com/reference/dockerfile/) e la [specifica Compose per le build](https://docs.docker.com/reference/compose-file/build/).

## Significato dei colori

Il punto descrive l'azione o la completezza dei controlli, non il numero di CVE. Un tag alternativo suggerito è un'informazione da valutare, non una modifica obbligatoria: viene evidenziato nella riga senza cambiare da solo il colore.

| Colore | Condizione nel nodo locale |
| --- | --- |
| Rosso | La data di fine supporto è passata, il ciclo è marcato EOL o non è più mantenuto. Un tag alternativo proposto da Renovate non basta da solo per il rosso. |
| Giallo | Serve una pull o ricreazione sullo stesso tag, oppure una rebuild locale con o senza `--pull`. Se la nuova immagine è già scaricata ma il container usa ancora quella precedente, Imageria chiede di ricrearlo. |
| Verde | Le date di fine supporto sono future o i flag indicano un ciclo mantenuto, e il digest remoto coincide con l'immagine in esecuzione oppure le sorgenti della build non richiedono una pull. Una proposta Renovate di tag più recente resta un suggerimento, evidenziato nella riga. Non significa zero CVE. |
| Grigio | Il prodotto/tag non ha una corrispondenza o un segnale di supporto affidabile su endoflife.date, l'origine o l'identità runtime/configurata non è coerente, oppure il registry o le sorgenti della build non sono confrontabili. Un fallimento non viene trattato come assenza di aggiornamenti. |
| Blu | Il controllo è in corso. |

Per uno stack con più servizi, il colore segue il caso più urgente: rosso, giallo, blu, grigio, verde.

## Limiti da tenere presenti

- Un nuovo digest sullo stesso tag, una proposta di tag alternativo e una release fuori supporto sono tre risultati distinti. Una proposta Renovate non è una pull confermata.
- `isEol` dice se il ciclo ha raggiunto l'EOL; `isMaintained` dice se resta qualsiasi livello di supporto, anche esteso. Possono quindi essere entrambi veri: il ciclo è EOL ma ha ancora supporto esteso. endoflife.date espone anche le date/fasi di supporto attivo ed esteso; Imageria usa il segnale EOL/mantenimento per il colore e presenta le alternative mantenute senza affermare che il relativo tag Docker sia già verificato.
- endoflife.date non copre ogni immagine e non sempre pubblica una data per ogni ciclo. Se mancano data e flag conclusivi, il caso resta grigio, senza dedurre il supporto dal solo `os-release`.
- Trivy è escluso dal controllo iniziale per ridurre il carico: si può avviare manualmente la scansione CVE di uno stack o di tutti gli stack. Le CVE e il supporto del sistema operativo rilevato da Trivy non determinano il colore principale.
- `COPY --from` remoto è controllato per la freschezza e il ciclo di supporto, ma non viene sottoposto a una scansione CVE separata prima della build. Trivy scansiona manualmente il risultato runtime.
- `RUN --mount=from=...`, download eseguiti da `RUN`, script custom e dipendenze implicite non sono dedotti come tag di immagini. Vanno dichiarati o richiedono controlli dedicati.
- Buildx o un builder remoto possono avere cache non visibili nell'image store Docker consultato dal nodo. Il confronto usa l'immagine locale che Docker espone; un ambiente di build diverso può richiedere controlli specifici del builder.
- I registry sono interrogati senza credenziali. Registry privati, limiti di richiesta, rete o piattaforma ambigua producono esiti non verificati.
- Se il runtime e il riferimento Compose puntano a immagini diverse, Imageria mantiene separati i risultati della scansione runtime e della configurazione; non attribuisce alla prima le CVE della seconda.
- Il controllo non avvia container fermi e non può inventariare container già rimossi, inclusi job terminati con `--rm`.

## Risultati separati dalla valutazione

Il bollino non riassume ogni dato. Il dettaglio mostra provenienza, CVE, suggerimenti, confronto con il registry, confronto `FROM`/`COPY --from`, stato del container e scansioni della configurazione. Il conteggio CVE può includere la stessa vulnerabilità in più pacchetti. Una scansione del filesystem esportato, un'origine non confermata o una provenienza probabile non equivalgono a una verifica completa dell'immagine originale.
