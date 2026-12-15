# Controlli delle immagini Compose

Questo documento descrive i controlli del nodo locale, il significato dei colori e i loro limiti. I controlli sono in sola lettura: Imageria non esegue pull, build, aggiornamenti o riavvii.

## Flusso

```mermaid
flowchart TD
    A[Container Compose ancora presente in Docker] --> B{Immagine runtime disponibile?}
    B --> D[Confronta ID runtime e riferimento Compose]
    D --> E{Origine confermata?}
    E -- registry --> F[endoflife.date + end-of-life.org]
    F --> G[Skopeo: digest registry contro immagine runtime]
    G --> H[Renovate: possibili tag alternativi in Compose]
    E -- build locale --> I[Le due fonti: FROM e COPY --from esterni]
    I --> J[Renovate: Dockerfile e dipendenze dichiarate]
    J --> K[Skopeo: tag FROM e COPY --from contro copie locali]
    K --> L[Docker/Skopeo: provenienza e materiali, separati dal controllo --pull]
    E -- incerta --> M[Controlli di origine incompleti: grigio]
    F --> N{Fine supporto terminata?}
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
| Immagine da registry | Ciclo e fasi di supporto del tag | endoflife.date, end-of-life.org | Basta una corrispondenza esatta prodotto/ciclo. Se più fonti riconoscono il ciclo ma discordano, la dashboard notifica la discrepanza; un segnale di fine supporto prevale per prudenza. EOL senza EOS è informativo e non rende rosso. Un ciclo più nuovo è un suggerimento, non un tag Docker già verificato. |
| Immagine da registry | Ricerca di tag alternativi dichiarati nel Compose | Renovate | Mostra proposte non applicate. Una proposta è un invito alla revisione, non prova che il tag attuale sia scaduto o incompatibile. Se Compose non è leggibile, può essere analizzato il riferimento in esecuzione, ma non viene identificato il file da cambiare. |
| Build locale | Analisi di `FROM` e delle dipendenze versionate del Dockerfile | Renovate | Cerca versioni o tag alternativi; non modifica il Dockerfile. Avvisi o dipendenze non valutate rendono incompleta questa analisi, ma non annullano un confronto Skopeo riuscito delle sorgenti immagine. |
| Build locale | Confronto del tag di ogni `FROM` esterno con l'immagine locale per piattaforma | Skopeo e Docker Engine | Se il digest remoto differisce dalla cache locale, indica che una futura build deve usare `--pull`; non dimostra che l'immagine in esecuzione abbia usato quel digest. Se manca una copia locale, la build scaricherà il riferimento. Un argomento, piattaforma o riferimento non risolto resta non verificato. |
| Build locale | Confronto di immagini esterne in `COPY --from=<immagine>` e contesti Compose `docker-image://` | Skopeo e Docker Engine | Usa lo stesso confronto per piattaforma del `FROM`. Alias di stage e contesti locali sono esclusi perché non sono tag di immagini registry. Variabili non risolte restano incomplete. |
| Build locale | Ciclo e fasi di supporto delle sorgenti immagini `FROM` e `COPY --from` | endoflife.date, end-of-life.org | Un EOS verificato su qualunque sorgente immagine esterna è rosso: `COPY --from` può introdurre tool distribuiti nell'immagine finale. Se il supporto di una sorgente non è verificabile, resta una nota d'incertezza; non è un disaccordo. Un EOL senza fine supporto è un suggerimento informativo. |
| Build locale | Materiali registrati nella provenienza dell'immagine | Docker Engine e Skopeo | Seleziona attestazioni il cui soggetto corrisponde al manifest del container e confronta i digest dichiarati. Solo un digest registrato cambiato può suggerire una rebuild. Una base probabile ricavata dai layer non è prova: il servizio resta grigio e Imageria non afferma che la rebuild serva. La firma della provenance non è verificata. |
| Entrambi | Vulnerabilità dell'immagine runtime o del filesystem del container | Trivy, avviato manualmente per stack o globalmente | Il controllo CVE è separato dai controlli che assegnano il colore. Se l'immagine non è più locale, può essere esportato il filesystem del container; i volumi montati sono esclusi e il risultato non rappresenta più i layer originali. |

Docker consente a `COPY --from` di indicare uno stage, un contesto nominato o un'immagine; per i contesti nominati Compose può usare anche una sorgente `docker-image://`. Imageria controlla le sorgenti immagine letterali e quelle Compose esplicitamente definite come immagini. I contesti filesystem/Git e gli altri input non immagine non sono controlli di tag registry. Vedi la [specifica Dockerfile](https://docs.docker.com/reference/dockerfile/) e la [specifica Compose per le build](https://docs.docker.com/reference/compose-file/build/).

## Significato dei colori

Il punto descrive l'azione o la completezza dei controlli, non il numero di CVE. Un tag alternativo suggerito è un'informazione da valutare, non una modifica obbligatoria: viene evidenziato nella riga senza cambiare da solo il colore.

| Colore | Condizione nel nodo locale |
| --- | --- |
| Rosso | La fine del supporto (EOS/security support) è passata o la fonte dichiara esplicitamente che il ciclo non è più mantenuto. EOL da solo non basta: viene trattato come una proposta informativa di versione, come Renovate. |
| Giallo | Per un'immagine locale, la provenance legata al manifest registra un digest di dipendenza cambiato e suggerisce la rebuild. Per un'immagine da registry, è disponibile una nuova immagine per il tag e serve pull/ricreazione. |
| Verde | Il digest dell'immagine remota coincide con il runtime oppure i digest delle dipendenze registrate nella provenance locale sono attuali; nessuna fonte conferma un EOS passato. La firma della provenance resta non verificata. EOL e cicli più nuovi restano suggerimenti informativi. Non significa zero CVE. |
| Grigio | Per una build locale, Imageria non trova provenance utilizzabile collegata al manifest in esecuzione oppure non riesce a confrontare tutti i digest delle dipendenze. Una base probabile dai layer resta un indizio, non prova, e non genera un avviso di rebuild. Anche identità, registry o sorgenti build non confrontabili rendono grigio il controllo. |
| Blu | Il controllo è in corso. |

Per uno stack con più servizi, il colore segue il caso più urgente: rosso, giallo, blu, grigio, verde.

## Limiti da tenere presenti

- Tag mobili come `latest`, `stable`, `rolling` ed `edge` non identificano da soli un ciclo. Se l'immagine pubblica l'etichetta OCI `org.opencontainers.image.version`, Imageria usa quella versione per la verifica; altrimenti il ciclo resta non verificato, mentre Skopeo continua a confrontare il digest del tag per rilevare una pull. Una proposta Renovate non è una pull confermata.
- `isEol` indica un traguardo EOL, mentre `isMaintained` segnala che resta manutenzione; possono essere entrambi veri. EOL da solo non rende rosso: se c'è un ciclo mantenuto più nuovo viene proposto come Renovate. `end-of-life.org` distingue la fine del supporto attivo (`eolFrom`) da quella standard (`eoasFrom`) ed estesa (`eoesFrom`): solo la fine delle fasi standard/estesa determina EOS; una fase non pubblicata non viene inventata. Se fonti che riconoscono lo stesso ciclo riportano stati o date di fine supporto diversi, Imageria mostra la discrepanza e mantiene prudenzialmente l'eventuale EOS.
- I due cataloghi non coprono ogni immagine e possono usare fasi differenti. `docker:…-cli` è ricondotto al ciclo `docker-engine` condiviso dalla famiglia di release Docker; il catalogo non pubblica un ciclo separato per l'immagine CLI. Non deduciamo il supporto dal solo `os-release`.
- Trivy è escluso dal controllo iniziale per ridurre il carico: si può avviare manualmente la scansione CVE di uno stack o di tutti gli stack. Le CVE e il supporto del sistema operativo rilevato da Trivy non determinano il colore principale.
- `COPY --from` remoto è controllato per la freschezza e il ciclo di supporto; un EOS riconosciuto è rosso. Non viene sottoposto a una scansione CVE separata prima della build. Trivy scansiona manualmente il risultato runtime.
- `RUN --mount=from=...`, download eseguiti da `RUN`, script custom e dipendenze implicite non sono dedotti come tag di immagini. Vanno dichiarati o richiedono controlli dedicati.
- Buildx o un builder remoto possono avere cache non visibili nell'image store Docker consultato dal nodo. Il confronto usa l'immagine locale che Docker espone; un ambiente di build diverso può richiedere controlli specifici del builder.
- I registry sono interrogati senza credenziali. Le richieste Skopeo non già in cache partono a intervalli di almeno 1 secondo su Docker Hub e sugli altri host; a ogni rate limit l'intervallo aumenta di 1 secondo fino a 60. Dopo cinque richieste riuscite scende di 1 secondo verso il valore iniziale. Manifest e configurazioni uguali vengono riutilizzati nell'intero controllo, anche tra stack e controlli `FROM`/`COPY --from`; la cache è temporanea e non persiste tra controlli o riavvii. I rate limit diversi dalla quota pull mettono in pausa la coda delle richieste a quell'host per un minuto, con pausa raddoppiata fino a 15 minuti se si ripetono; la stessa query viene ritentata fino a due volte. Se Docker Hub segnala quota pull esaurita, Imageria evita i retry e salta ulteriori query anonime all'host per sei ore. Le risposte già in cache restano utilizzabili. Registry privati, rete o piattaforma ambigua producono esiti non verificati.
- Docker Hub documenta sia i limiti ai pull su sei ore sia un limite anti-abuso su tutte le richieste: quest'ultimo varia col carico ed è indicato nell'ordine delle migliaia al minuto. I controlli di versione non consumano il budget dei pull. Per GHCR pubblico la documentazione Container Registry consultata permette l'accesso anonimo, ma non pubblica un tetto numerico per le richieste OCI; i limiti della GitHub REST API sono separati e non vanno applicati automaticamente al protocollo del registry. Riferimenti: [limiti e anti-abuso Docker Hub](https://docs.docker.com/docker-hub/usage/), [definizione dei pull](https://docs.docker.com/docker-hub/usage/pulls/), [Container Registry GitHub](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry).
- Se il runtime e il riferimento Compose puntano a immagini diverse, Imageria mantiene separati i risultati della scansione runtime e della configurazione; non attribuisce alla prima le CVE della seconda.
- Il controllo non avvia container fermi e non può inventariare container già rimossi, inclusi job terminati con `--rm`.

## Risultati separati dalla valutazione

Il bollino non riassume ogni dato. Il dettaglio mostra provenienza, CVE, suggerimenti, confronto con il registry, confronto `FROM`/`COPY --from`, stato del container e scansioni della configurazione. Il conteggio CVE può includere la stessa vulnerabilità in più pacchetti. Una scansione del filesystem esportato, un'origine non confermata o una provenienza probabile non equivalgono a una verifica completa dell'immagine originale.
