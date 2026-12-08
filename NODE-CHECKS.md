# Controlli delle immagini Compose

Questo documento descrive i controlli del nodo locale, il significato dei colori e i loro limiti. I controlli sono in sola lettura: Imageria non esegue pull, build, aggiornamenti o riavvii.

## Flusso

```mermaid
flowchart TD
    A[Container Compose ancora presente in Docker] --> B{Immagine runtime disponibile?}
    B -- no --> C[Esporta e scansiona il filesystem del container]
    C --> C1[Risultato incompleto: volumi esclusi, provenienza non verificabile]
    B -- sì --> D[Confronta ID runtime e riferimento Compose]
    D --> E[Trivy scansiona l'immagine runtime]
    D --> F{Origine confermata?}
    F -- registry --> G[Skopeo: digest registry contro immagine runtime]
    G --> H[Renovate: possibili tag alternativi in Compose]
    H --> I[Colore: proposta alternativa da sola verde]
    F -- build locale --> J[Renovate: Dockerfile e dipendenze dichiarate]
    J --> K[Skopeo: tag FROM e COPY --from contro copie locali]
    K --> L[Docker/Skopeo: provenienza e materiali, separati dal controllo --pull]
    L --> M[Colore: rebuild o --pull sullo stesso tag giallo]
    F -- incerta --> N[Controlli di origine incompleti: grigio]
    E --> O{Sistema operativo supportato?}
    O -- no --> P[Rosso: serve una base o un'immagine supportata]
    O -- sì --> Q[Contribuisce a verde, se i controlli richiesti sono completi]
    O -- non determinato --> R[Grigio]
```

## Controlli per origine

| Caso | Controllo | Componente | Cosa dimostra e cosa suggerisce |
| --- | --- | --- | --- |
| Immagine da registry | Identità dell'immagine, confronto del digest della piattaforma con il tag attuale | Docker Engine e Skopeo | Se il tag punta a un'immagine diversa, c'è una pull disponibile: pull e ricrea il servizio, poi ripeti la scansione. Non dimostra che la pull risolva le CVE. |
| Immagine da registry | Ricerca di tag alternativi dichiarati nel Compose | Renovate | Mostra proposte non applicate. Una proposta è un invito alla revisione, non prova che il tag attuale sia scaduto o incompatibile. Se Compose non è leggibile, può essere analizzato il riferimento in esecuzione, ma non viene identificato il file da cambiare. |
| Build locale | Analisi di `FROM` e delle dipendenze versionate del Dockerfile | Renovate | Cerca versioni o tag alternativi; non modifica il Dockerfile. Avvisi o dipendenze non valutate rendono incompleta questa analisi, ma non annullano un confronto Skopeo riuscito delle sorgenti immagine. |
| Build locale | Confronto del tag di ogni `FROM` esterno con l'immagine locale per piattaforma | Skopeo e Docker Engine | Se il digest di configurazione remoto differisce dall'ID locale, consiglia la build con `--pull`. Se manca una copia locale, la build scarica il riferimento. Un argomento, piattaforma o riferimento non risolto resta non verificato. |
| Build locale | Confronto di immagini esterne in `COPY --from=<immagine>` e contesti Compose `docker-image://` | Skopeo e Docker Engine | Usa lo stesso confronto per piattaforma del `FROM`. Alias di stage e contesti locali sono esclusi perché non sono tag di immagini registry. Variabili non risolte restano incomplete. |
| Build locale | Materiali registrati nella provenienza dell'immagine | Docker Engine e Skopeo | Seleziona attestazioni legate al manifest del container e confronta i digest dichiarati. Un confronto di layer può suggerire una base probabile, ma non la prova. Questa evidenza non sostituisce il controllo che determina se la prossima build deve usare `--pull`. |
| Entrambi | Vulnerabilità e supporto della distribuzione nell'immagine in esecuzione | Trivy | Mostra i conteggi CVE e se la distribuzione rilevata è supportata. I conteggi CVE non determinano il colore del punto. Il controllo riguarda il sistema operativo nell'immagine, non il supporto commerciale o il ciclo di vita del tag dell'applicazione. |
| Container presente ma immagine runtime rimossa | Esportazione del filesystem e scansione di ripiego | Docker Engine e Trivy | I volumi montati sono esclusi; layer originali e provenienza non sono più disponibili. Il risultato resta incompleto. |

Docker consente a `COPY --from` di indicare uno stage, un contesto nominato o un'immagine; per i contesti nominati Compose può usare anche una sorgente `docker-image://`. Imageria controlla le sorgenti immagine letterali e quelle Compose esplicitamente definite come immagini. I contesti filesystem/Git e gli altri input non immagine non sono controlli di tag registry. Vedi la [specifica Dockerfile](https://docs.docker.com/reference/dockerfile/) e la [specifica Compose per le build](https://docs.docker.com/reference/compose-file/build/).

## Significato dei colori

Il punto descrive l'azione o la completezza dei controlli, non il numero di CVE. Un tag alternativo suggerito è un'informazione da valutare, non una modifica obbligatoria: viene evidenziato nella riga senza cambiare da solo il colore.

| Colore | Condizione nel nodo locale |
| --- | --- |
| Rosso | Trivy segnala la distribuzione in esecuzione fuori supporto: serve passare a un'immagine o a una base supportata. Un tag alternativo proposto da Renovate non basta da solo per il rosso. |
| Giallo | Serve una pull o ricreazione sullo stesso tag, oppure una rebuild locale con o senza `--pull`. Se la nuova immagine è già scaricata ma il container usa ancora quella precedente, Imageria chiede di ricrearlo. |
| Verde | I controlli essenziali sono completi: il digest del tag remoto coincide con l'immagine in esecuzione, oppure le sorgenti immagine della build non richiedono una pull; Trivy identifica il sistema operativo come supportato. Una proposta Renovate di tag più recente resta un suggerimento, evidenziato nella riga. Non significa zero CVE. |
| Grigio | Origine o identità runtime/configurata non sono coerenti, il registry o le sorgenti della build non sono confrontabili, oppure Trivy non determina scansione o supporto del sistema operativo. Un fallimento non viene trattato come assenza di aggiornamenti. |
| Blu | Il controllo è in corso. |

Per uno stack con più servizi, il colore segue il caso più urgente: rosso, giallo, blu, grigio, verde.

## Limiti da tenere presenti

- Un nuovo digest sullo stesso tag, una proposta di tag alternativo e un sistema operativo fuori supporto sono tre risultati distinti. Una proposta Renovate non è una pull confermata.
- Trivy verifica il supporto della distribuzione rilevata; non conosce automaticamente la politica di supporto del maintainer di ogni immagine applicativa. Non c'è ancora un controllo generico per tag dichiarati deprecati dal produttore.
- `COPY --from` remoto è controllato per la freschezza del tag, ma non viene sottoposto a una scansione separata prima della build. Trivy scansiona invece il risultato runtime.
- `RUN --mount=from=...`, download eseguiti da `RUN`, script custom e dipendenze implicite non sono dedotti come tag di immagini. Vanno dichiarati o richiedono controlli dedicati.
- Buildx o un builder remoto possono avere cache non visibili nell'image store Docker consultato dal nodo. Il confronto usa l'immagine locale che Docker espone; un ambiente di build diverso può richiedere controlli specifici del builder.
- I registry sono interrogati senza credenziali. Registry privati, limiti di richiesta, rete o piattaforma ambigua producono esiti non verificati.
- Se il runtime e il riferimento Compose puntano a immagini diverse, Imageria mantiene separati i risultati della scansione runtime e della configurazione; non attribuisce alla prima le CVE della seconda.
- Il controllo non avvia container fermi e non può inventariare container già rimossi, inclusi job terminati con `--rm`.

## Risultati separati dalla valutazione

Il bollino non riassume ogni dato. Il dettaglio mostra provenienza, CVE, suggerimenti, confronto con il registry, confronto `FROM`/`COPY --from`, stato del container e scansioni della configurazione. Il conteggio CVE può includere la stessa vulnerabilità in più pacchetti. Una scansione del filesystem esportato, un'origine non confermata o una provenienza probabile non equivalgono a una verifica completa dell'immagine originale.
