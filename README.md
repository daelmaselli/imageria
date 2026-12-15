# Imageria

<p align="center"><strong>Le immagini container invecchiano in silenzio. Imageria ti mostra cosa è cambiato e qual è il prossimo intervento utile.</strong><br>
Una dashboard self-hosted per seguire le immagini in esercizio e accompagnare i progetti container dalla sorgente alla pubblicazione.</p>

Imageria tratta due cicli distinti: **Runtime** per le immagini già usate dai container sul nodo e **Projects** per i progetti da cui preparare immagini da distribuire altrove.

| **Runtime** | **Projects** |
| --- | --- |
| Osserva immagini e container Compose del nodo Imageria: digest, supporto, scansioni e spazio Docker usato da immagini, container, volumi e cache di build. Indica se serve una pull o una ricreazione; non le esegue. | Segue sorgenti di sviluppo, candidate, scansioni e pubblicazione al registry, da cui le immagini saranno distribuite agli ambienti di esecuzione. È un prototipo ancora parziale. |

> **Projects è ancora prototipale.** Oggi offre controlli manuali, candidate e pubblicazione GHCR in casi limitati; non ha ancora la copertura né l’integrazione del ciclo Runtime. La direzione futura è applicare ai progetti, con gli adattamenti necessari, gli stessi meccanismi di verifica, rilievi e azioni usati per le immagini in esercizio.

La build di un progetto viene eseguita sull’host Docker configurato da Imageria. Le immagini pubblicate sono destinate agli ambienti in cui saranno poi eseguite; Projects non monitora quei container.

## Guarda cosa fa

Le schermate mostrano l’interfaccia attuale. Sono state acquisite con Firefox usando dati sintetici: non contengono inventari, credenziali o dettagli di installazioni reali.

### Runtime — immagini dei container sul nodo

Raggruppa per stack i servizi Compose presenti sul nodo Imageria e mette in evidenza immagini aggiornate, pull disponibili, release fuori supporto e verifiche incomplete. In cima trovi i conteggi di servizi controllati, stack, servizi che richiedono attenzione e spazio reclaimable Docker; il riepilogo del disco precede gli stack e segnala in giallo almeno 1 GiB reclaimable. Puoi controllare tutto il nodo o un singolo stack.

![Scheda Runtime: inventario delle immagini dei container sul nodo con stati e riepiloghi CVE](docs/images/dashboard-runtime.png)

**Stati diversi, nella stessa scansione.** L’esempio sintetico mostra release supportate, una pull disponibile, una release fuori supporto e controlli non verificabili. I conteggi CVE restano separati dal colore principale.

![Dettaglio Runtime con stati verde, giallo, rosso e grigio, proposte e conteggi CVE](docs/images/dashboard-runtime-states.png)

**Presa in carico.** Il badge resta visibile sulla riga del servizio; il pulsante si trova nel dettaglio, prima delle azioni suggerite, così le informazioni di stato usano tutta la larghezza disponibile.

![Dettaglio servizio con badge di acknowledge e pulsante prima delle azioni suggerite](docs/images/dashboard-runtime-service-details.png)

**Controllo in corso.** Il blu segnala un’attività ancora in esecuzione; non anticipa l’esito.

![Scheda Runtime con un servizio evidenziato in blu mentre il controllo è in corso](docs/images/dashboard-runtime-progress.png)

### Projects — ciclo di sviluppo e pubblicazione

Mostra il percorso dalla verifica della sorgente alla build e alla scansione della candidata. Dopo la revisione, una pubblicazione esplicita invia l’immagine al registry, per distribuirla altrove. Il controllo dei container installati su quei sistemi non fa parte di questa scheda.

![Dashboard attuale: vista progetti e operazioni](docs/images/dashboard-projects.png)

**Dettagli della candidata.** Qui si vedono l’esito Trivy, il riepilogo delle vulnerabilità e l’anteprima della pubblicazione, che non parte senza conferma.

![Dettagli di una candidata: build, scansione Trivy, vulnerabilità e revisione prima della pubblicazione](docs/images/dashboard-project-details.png)

## Un flusso chiaro, senza automazioni a sorpresa

Imageria orchestra strumenti già noti: Docker/BuildKit costruisce, Trivy scansiona e i registry forniscono i digest. La dashboard conserva i risultati e distingue un problema reale da un controllo incompleto. Un errore non viene presentato come esito positivo.

Le verifiche in sola lettura non eseguono pull, modifiche ai file o riavvii. Build e pubblicazione sono operazioni separate: puoi ispezionare la candidata e i suoi risultati prima di confermare una push. Imageria non si limita alle immagini già in esecuzione né a un singolo servizio Git o registry.

**Vuoi approfondire?** Continua con lo [stato delle funzionalità](#stato-attuale-del-prototipo), i [controlli Runtime](#runtime-stack-compose-sul-nodo), il [ciclo Projects](#projects-dal-sorgente-alla-pubblicazione), i [passaggi per iniziare](#avvio), la [roadmap](ROADMAP.md) oppure il [progetto delle notifiche](NOTIFICATIONS-DESIGN.md).

Il nodo espone le funzionalità tramite API documentate, utilizzabili anche da client di terze parti. La dashboard web predefinita, servita su `/`, è un client delle stesse API e richiede JavaScript. Un eventuale client senza JavaScript sarà un client API separato. La separazione fra core, API e dashboard è completata; [ARCHITECTURE-PLAN.md](ARCHITECTURE-PLAN.md) riassume i confini e le verifiche. Le funzionalità previste ma non ancora disponibili sono raccolte nella [roadmap](ROADMAP.md).

<details>
<summary>Direzione futura (concept, non implementato)</summary>

La roadmap considera più nodi, canali di notifica aggiuntivi, CLI e un client accessibile senza JavaScript. L’immagine seguente è un mockup concettuale, non una schermata di funzionalità disponibili.

![Mockup concettuale della futura dashboard Imageria, con più nodi, notifiche, CLI e client senza JavaScript](docs/images/roadmap-concept.png)

</details>

## Principi e obiettivi

- Un progetto descrive sorgente, controlli, build, destinazione e politiche. La configurazione YAML resta leggibile e modificabile sia a mano sia dalla dashboard; segreti esclusi.
- Sorgenti previsti: Git remoto con copia gestita, repository Git locale con o senza origin, oppure directory locale senza Git. Controlli previsti: variazioni del sorgente e del remoto, immagini `FROM`, dipendenze esplicite (anche Git), vulnerabilità e script personalizzati.
- Il sistema deve distinguere tra CVE rilevata, correzione disponibile, rebuild utile e correzione effettivamente verificata. Un controllo fallito non significa «nessun problema»; una build o una scansione nuove non dimostrano che il contenuto sia cambiato.
- La sequenza prevista è rilevare → spiegare → proporre → costruire una candidata → testare e confrontare → approvare o applicare il cambiamento ai sorgenti → pubblicare esattamente la candidata verificata. L'installazione in produzione è separata dalla pubblicazione.
- Le politiche sono per progetto e per operazione: sola notifica, azioni manuali o automazione esplicita, anche differenziata per aggiornamento sorgente, commit/push Git, build e push registry. Nella modalità manuale nessuna modifica al sorgente o pubblicazione senza conferma.
- Git host, registry, notifiche e runner di build sono componenti separati: GitHub, GitLab, server Git, GHCR, Docker Hub, GCR e registry privati devono poter essere combinati. L'autenticazione va associata a ogni servizio, con credenziali protette e privilegi minimi.
- La dashboard deve mostrare stato per controllo, motivi e cronologia, log, differenze, scansioni ed esito delle operazioni. Deve rendere evidenti errori, controlli incompleti e azioni non ancora disponibili. Anche le notifiche devono essere configurabili.
- Renovate è un'integrazione opzionale per repository Git supportati; il suo funzionamento su directory locali non va dato per acquisito. I comandi arbitrari nei Dockerfile non sono tutti rilevabili automaticamente: servono anche dipendenze dichiarate.

## Stato attuale del prototipo

| Funzione | Stato |
| --- | --- |
| Docker Compose, dashboard HTTP e autenticazione Basic | Disponibili; solo un'istanza |
| API HTTP | Contratto stabile v1 per inventario, configurazione, credenziali, pianificazioni e avvio delle operazioni; la dashboard JavaScript predefinita usa le API; richiede JavaScript |
| YAML modificabile da web o disco, con controllo conflitti | Disponibile come editor testuale; un file non valido sospende i controlli |
| Projects: variazioni del sorgente in directory locale o branch Git HTTPS pubblico | Disponibile; il branch è confrontato con il commit della candidata riuscita; per le directory resta la baseline iniziale |
| Projects: scansione Trivy dell'immagine configurata o candidata | Disponibile in forma prototipale; risultati nell'archivio dell'istanza Imageria |
| Projects: build manuale da Git HTTPS pubblico o directory sorgente e nuova scansione | Disponibile in forma prototipale; eseguita sul Docker host configurato; nessun test funzionale automatico |
| Confronto delle CVE rispetto alla precedente scansione riuscita | Disponibile per l'ultima prova, se è presente un riferimento; confronta coppie CVE/pacchetto |
| Proposta e verifica delle correzioni dei pacchetti OS | Prototipo per Alpine, Debian, Ubuntu, Red Hat, Rocky e AlmaLinux; verifica su immagine separata, non applica il diff |
| Projects: push manuale GHCR | Disponibile in forma prototipale con anteprima e conferma esplicita della candidata scansionata; visibilità da verificare su GitHub |
| Applicazione proposte, modifiche automatiche, commit/push Git | Non implementati |
| Repository privati, registry privati diversi da GHCR e gestione avanzata segreti | Non implementati |
| Projects: controllo manuale delle dipendenze Dockerfile con Renovate | Disponibile in modalità sperimentale sull'host Imageria, sola lettura; mostra proposte, non le applica né le verifica automaticamente |
| Runtime: inventario degli stack Compose del nodo, controlli per stack o globali | Disponibile in sola lettura per container Compose attivi e fermi ancora presenti su Docker; risolve anche il nome predefinito `<progetto>-<servizio>` per le build senza `image:` e distingue l'ID runtime dal riferimento configurato. La dashboard ordina prima gli stack con finding non acknowledged per data dell'ultimo evento (con l'ultimo controllo come ripiego), poi quelli con finding tutti acknowledged e infine quelli verdi; mostra stato, breve indicazione dell'azione, dimensione Docker dell'immagine e badge acknowledge sempre visibile accanto al servizio. Il controllo acknowledge/unacknowledge è unico per servizio e si trova nel dettaglio. Sopra l'elenco mostra conteggi di servizi controllati, stack, servizi da seguire e reclaimable Docker |
| Runtime: uso disco Docker | Disponibile in sola lettura tramite Docker Engine; la dashboard presenta il riepilogo espandibile prima degli stack, con immagini, container, volumi e cache di build. Mostra il reclaimable anche in un badge giallo quando raggiunge 1 GiB e segnala quante categorie non forniscono il dato. Ogni categoria apre fino a 50 dei suoi oggetti più grandi. Le dimensioni delle immagini possono includere layer condivisi; non misura lo spazio libero dell'intero filesystem e non esegue pulizie. Se le notifiche sono attive, segnala per categoria lo spazio recuperabile oltre la soglia configurata |
| Ciclo di supporto di immagini e basi | endoflife.date e end-of-life.org; basta un match esatto, le discrepanze tra match sono mostrate e un EOS segnalato prevale per prudenza |
| Runtime: scansione CVE degli stack Compose del nodo | Trivy si avvia manualmente per stack o globalmente; il YAML può pianificare scansioni globali senza risultati validi per il digest corrente o di tutte le immagini; ogni risultato è legato al digest e non determina il colore principale |
| Scheduler locale Runtime | Job cron definiti nel YAML per inventario completo e, facoltativamente, scansione Trivy; stato e prossimi avvii consultabili via API e dashboard |
| Runtime: sorgenti immagine delle build locali | La provenienza SLSA legata al manifest in esecuzione registra i digest delle dipendenze; un digest registrato cambiato può consigliare una rebuild. Se la provenance manca o l'identificazione è solo probabile tramite layer, il controllo essenziale è grigio e non afferma che la rebuild serva. Il confronto separato dei tag `FROM`/`COPY --from` con la cache locale indica se una build futura deve usare `--pull`, ma non prova che l'immagine in esecuzione vada ricostruita. La firma della provenance non è verificata |
| Provenienza delle build Runtime e Projects | Imageria usa la provenance Docker/BuildKit nativa quando è disponibile e collegata al manifest dell'immagine, anche per build manuali. Un meccanismo aggiuntivo di cattura o persistenza sarà valutato solo se un percorso di build non espone materiali completi e utilizzabili; i dettagli sono in [ROADMAP.md](ROADMAP.md) |
| Monitoraggio automatico `FROM`, Git interno ai Dockerfile, script custom | Non implementati |
| Notifiche Runtime via email | Invio email disponibile se abilitato; finding correnti e acknowledge dei servizi restano disponibili anche con l'email disabilitata. Report completi per nodo, raccolta eventi, promemoria aggregati e retry delle consegne. Provider SMTP diretto, non integrazione automatica con il comando sSMTP dell'host |
| Notifiche dei finding Projects, provider aggiuntivi e politiche automatiche | Non implementati |
| Configurazione guidata completa e storico completo | Non implementati |
| Projects: build da repository Git ospitati localmente e worker remoti | Non implementati |

Valori storici non validi relativi al supporto del sistema operativo vengono trattati come sconosciuti e non come una verifica riuscita.

Per il dettaglio dei controlli Runtime su immagini in esercizio e sorgenti delle build, con componenti, colori e limiti, vedi [NODE-CHECKS.md](NODE-CHECKS.md). Le funzionalità attuali di Projects, ancora prototipali, sono descritte nelle sezioni successive.

Il confronto è riferito all'ultima scansione registrata e non prova che una CVE sia definitivamente risolta; può risentire dei cambiamenti nel database di Trivy. Non si può ancora approvare l'applicazione di un diff dall'interfaccia. Se si cambia sorgente o configurazione mantenendo il nome del progetto, la baseline può non essere più confrontabile e va trattata con cautela.

## Pianificare i controlli Runtime

Ogni nodo può eseguire controlli Runtime a orari definiti nel YAML, senza un crontab sull'host. Lo scheduler interpreta espressioni cron numeriche a cinque campi (minuto, ora, giorno del mese, mese, giorno della settimana) nel fuso indicato. Supporta `*`, liste, intervalli e passi; per esempio `0 6 * * *` significa ogni giorno alle 06:00. Il fuso orario predefinito è `UTC`; impostalo esplicitamente, per esempio `Europe/Rome`, se vuoi gli orari locali.

```yaml
scheduler:
  timezone: Europe/Rome
  jobs:
    - id: inventario-runtime
      cron: "0 */6 * * *"
      request:
        method: POST
        path: /api/v1/node-checks
        body: {}
    - id: scansione-cve
      cron: "0 4 * * 1"
      request:
        method: POST
        path: /api/v1/node-scans
        body:
          missing_only: true
```

Sono pianificabili solo `POST /api/v1/node-checks` su tutti gli stack e `POST /api/v1/node-scans` su tutte le immagini, con `missing_only` opzionale. Non si possono pianificare endpoint o comandi arbitrari. Le attività usano lo stesso lock dei controlli avviati dalla dashboard o da client API; quando il nodo è occupato, il job resta in attesa. Lo stato del calendario è persistente: dopo un riavvio viene eseguito al massimo un avvio rimasto indietro per job, senza recuperare ogni singola occorrenza persa. Un nuovo job aspetta la prossima occorrenza, non parte subito. Il cambio dell'ora legale salta gli orari locali inesistenti e non ripete gli orari ambigui.

La dashboard mostra fuso, prossima esecuzione e ultimo esito. I client possono leggere `GET /api/v1/schedules`; le singole esecuzioni compaiono anche in `GET /api/v1/operations`. Una scansione Trivy pianificata aggiorna i risultati CVE, ma le CVE non sono ancora incluse nei report email.

## Notifiche Runtime via email

Ogni nodo invia i propri report tramite SMTP quando le notifiche sono abilitate. Il report è autosufficiente: include le azioni correnti ordinate per intervento e le novità recenti. Pull, ricreazioni, rebuild con `--pull`, immagini fuori supporto e verifiche incomplete sono raggruppati per servizio. Le operazioni fallite o interrotte vengono segnalate tra le novità. Un controllo Runtime fallito non risolve le condizioni già registrate.

Per abilitarle, aggiungi alla configurazione YAML un blocco come questo, sostituendo i valori di esempio:

```yaml
notifications:
  enabled: true
  provider: email
  node_name: nodo-produzione
  window_minutes: 5
  reminder_hours: 24
  docker_df:
    minimum_reclaimable_bytes: 1073741824 # 1 GiB complessivo; 0 segnala qualsiasi spazio recuperabile
  email:
    host: smtp.example.invalid
    port: 587
    security: starttls # starttls, ssl oppure none per un relay fidato
    sender: imageria@example.invalid
    recipients:
      - operatore@example.invalid
    auth_required: true
```

Le impostazioni SMTP non segrete vanno nel YAML. Con `auth_required: true`, conserva username e password in `data/secrets/notification-email.json`, con permessi `0600` (directory `data/secrets/` `0700`), nel formato `{"username":"...","password":"..."}`. I segreti non sono cifrati: proteggi il volume e i backup. La dashboard mostra lo stato e i report, ma non gestisce i parametri SMTP o le credenziali. Per un relay senza autenticazione imposta `auth_required: false`; la modalità `none` non cifra il traffico e non accetta credenziali. Il provider SMTP si collega direttamente dal container: sSMTP sull'host non è usato automaticamente, perché è un client di invio e non un server SMTP in ascolto. Un relay dell'host deve essere esposto in modo controllato e raggiungibile dal container.

Una finestra di raccolta di cinque minuti e promemoria ogni 24 ore sono i valori iniziali; `reminder_hours: 0` disabilita i promemoria. Il controllo Docker df avviene ogni cinque minuti: quando la somma dello spazio che Docker dichiara recuperabile raggiunge la soglia configurata, il report indica per categoria quanto esaminare. La soglia predefinita è 1 GiB. È una stima Docker, non misura lo spazio libero del filesystem e non esegue pulizie. La finestra si sospende durante un inventario Runtime in corso e riprende al termine. Gli acknowledge dei finding di servizio sono nel dettaglio dei servizi non verdi; sulla riga resta visibile un badge con il conteggio dei rilievi presi in carico, anche a dettaglio chiuso. I finding Docker globali restano nel pannello Notifications. Prendere in carico una condizione non la risolve e la silenzia finché il suo stato significativo non cambia. La dashboard mostra lo stato, i report e consente di riprovare una consegna fallita.

Sono disponibili `GET /api/v1/notifications`, `POST /api/v1/notification-credentials`, `POST /api/v1/notification-verify`, `POST /api/v1/notification-test`, `POST /api/v1/notifications/acknowledgements` e `POST /api/v1/notifications/retry`. Dettagli, limiti e garanzia di consegna sono nel [progetto delle notifiche](NOTIFICATIONS-DESIGN.md). Le notifiche non avviano pull, rebuild o ricreazioni.

## Struttura del progetto

I moduli del core sono in `core/`, quelli dell’API in `api/`; `dashboard/` serve gli asset statici della dashboard e le traduzioni. Il client web è in `web/`, il contratto OpenAPI in `schema/` e i test in `tests/`. Il punto di avvio `app.py` e i file Docker restano nella directory principale. La configurazione e i dati attivi restano in `data/`.

## Traduzioni

La dashboard JavaScript usa l’inglese per impostazione predefinita. Il modello gettext si rigenera con `python3 tools/extract_translations.py`; l’estrazione controlla tutte le stringhe visibili registrate e il test Firefox copre gli stati dinamici rappresentativi. I diagnostici già salvati restano nella lingua originale. Non sono ancora forniti cataloghi tradotti.

Per preparare, ad esempio, un catalogo italiano servono gli strumenti gettext:

```sh
mkdir -p locale/it/LC_MESSAGES
msginit --no-translator --locale=it --input=locale/imageria.pot --output-file=locale/it/LC_MESSAGES/imageria.po
# Tradurre il file .po, mantenendo tutti i segnaposto tra parentesi graffe.
msgfmt --check -o locale/it/LC_MESSAGES/imageria.mo locale/it/LC_MESSAGES/imageria.po
```

Il catalogo compilato deve essere presente nell’immagine o montato nella directory `locale/` dell’applicazione; `IMAGERIA_LANGUAGE=it` lo seleziona all’avvio. Se il catalogo o un messaggio mancano, viene usato l’inglese. Per i messaggi con valori variabili, una traduzione che cambia i segnaposto viene ignorata per non nascondere dettagli essenziali.

## Avvio

```sh
cd /root/docker/imageria
docker compose up -d --build
```

## Versione, build e release

`VERSION` è il riferimento di versione del progetto. I commit usano [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `feat` genera una minor, `fix` una patch e una modifica incompatibile è indicata con `!` o `BREAKING CHANGE`. Prima di `1.0.0`, anche una modifica incompatibile incrementa solo la minor. La configurazione iniziale parte da `0.0.0`, quindi il primo rilascio proposto è `0.1.0`.

Il workflow GitHub Release Please aggiorna `VERSION` e `CHANGELOG.md` in una PR di rilascio. Dopo il merge crea il tag `vX.Y.Z`; il medesimo flusso costruisce l'immagine per `linux/amd64` e `linux/arm64` e la pubblica su GHCR come `X.Y.Z` e `latest`. La GitHub Release resta in bozza finché il push dell'immagine non riesce. Per permettere la PR automatica, abilita **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests**.

Per lo sviluppo, `make build` costruisce localmente il tag `devel` dal checkout usando l'override `docker-compose.dev.yml`; `make up` ricostruisce l'immagine e avvia il servizio con il Compose comune. `make push` usa Buildx per costruire e pubblicare su GHCR il tag `devel` per `linux/amd64` e `linux/arm64`; ricostruisce dal checkout corrente e non riutilizza l'immagine locale. `make git-push` invia invece il branch Git. `make dev-publish FILES="..." MSG="fix: ..."` committa i file indicati, ricostruisce in locale, fa push del branch e poi pubblica l'immagine multipiattaforma `devel`. Questi target richiedono l'autenticazione GHCR già configurata e non modificano `latest` né creano una release. La versione, il commit e l'eventuale stato modificato compaiono nella dashboard e in `GET /api/v1/version`. Un checkout pulito su un tag mostra la versione del tag; gli altri checkout sono marcati come build `-dev`, con commit e stato dirty. Il rilascio ufficiale parte dalla PR generata su GitHub, non da una build locale. Vedi [devel/README.md](devel/README.md).

Come direzione futura, Imageria valuta plugin per aggiungere controlli (`CheckPlugin`), produrre rilievi (`Finding`) e collegarli ad azioni (`Action` e `ActionHandler`). I plugin dichiareranno i requisiti host, come l'accesso al socket Docker o ai file Compose. Questo modello è in progettazione e non è ancora implementato; il flusso previsto è descritto in [CHECKS-ACTIONS-FLOW.md](CHECKS-ACTIONS-FLOW.md). Le notifiche Runtime via email sono disponibili; provider aggiuntivi e notifiche dei finding Projects restano da implementare. Il progetto è descritto in [NOTIFICATIONS-DESIGN.md](NOTIFICATIONS-DESIGN.md).

La dashboard è disponibile sulla porta pubblicata `8098` del server Docker, se il nome host risolve e la porta è raggiungibile. Al primo avvio genera la password in `data/dashboard-password` (permessi 600); il nome utente è `imageria`. Per leggere la password: `cat data/dashboard-password`. L'accesso usa autenticazione HTTP Basic: senza HTTPS la password viaggia in chiaro; usa una rete fidata oppure configura un proxy HTTPS prima di esporla su reti non fidate.

`GET /api/v1/stacks` restituisce in JSON l'ultimo inventario locale, con nomi dei campi in inglese e stato derivato dagli stessi criteri della dashboard, lifecycle, digest e proposte di aggiornamento. Il parametro `?details=true` include anche percorsi Compose, risultati Trivy e dettagli necessari per le azioni consigliate; l’endpoint richiede autenticazione. `POST /api/v1/node-checks` accetta un oggetto JSON vuoto per controllare tutti gli stack, oppure `{"stack":"nome"}` per uno stack già rilevato. `POST /api/v1/node-scans` avvia invece Trivy manualmente su tutti gli stack o sullo stack indicato; `{"missing_only":true}` limita la scansione alle immagini senza un risultato completo associato al digest corrente. Ogni risultato riporta `scan_image_digest`; se il digest cambia, il risultato precedente non viene presentato come scansione corrente. Entrambi restituiscono 202 se avviati, 409 se un'operazione è già in corso e 404 se lo stack non è noto. Il risultato è consultabile nell'inventario. I controlli restituiscono un `operation_id` consultabile con `GET /api/v1/operations/{id}`. `finished` indica che il worker è terminato, non che tutti i controlli siano riusciti: consultare i risultati. Le operazioni ancora in corso al riavvio sono segnate `interrupted`. Anche i controlli pianificati sono registrati quando iniziano; `GET /api/v1/operations` mostra le 100 operazioni più recenti, senza registrare i cicli inattivi. Le API usano le stesse credenziali Basic della dashboard. I risultati di ogni risposta sono letti da un’istantanea coerente del database. Il contratto OpenAPI v1 è disponibile autenticandosi su `/api/v1/openapi.json`. Gli errori di archiviazione sono restituiti come risposte JSON 503, senza dettagli del database; percorsi API sconosciuti e origini non autorizzate restituiscono anch’essi errori JSON strutturati. Non è ancora disponibile autenticazione dedicata ai client.

L’API è versionata nel percorso `/api/v1` e segue il contratto stabile 1.0: i client devono tollerare campi aggiuntivi e valori `null` documentati e non assumere che un controllo mancante sia riuscito. I campi, i significati, i codici HTTP e i codici di errore esistenti restano compatibili all’interno di v1; una modifica incompatibile richiede un nuovo percorso versionato. I timestamp documentati sono in secondi Unix. Le API usano l’utente `imageria` e la stessa password Basic della dashboard, senza ruoli o credenziali separate; una richiesta senza credenziali valide riceve 401. Le richieste di scrittura con intestazione `Origin` di un host diverso sono rifiutate. Basic non cifra le credenziali: per client remoti usare HTTPS o un tunnel protetto. L’OpenAPI distribuito descrive il contratto v1.

`GET /api/v1/configuration` restituisce il contenuto YAML e una revisione; `POST` allo stesso percorso accetta `content` e `revision`, valida il file e rifiuta con 409 una revisione superata. La configurazione non deve contenere segreti.

`POST /api/v1/credentials` salva una credenziale GHCR tramite i campi JSON `name`, `username` e `token`. La risposta non restituisce il token. Come per la dashboard, usare HTTPS o un tunnel protetto quando si inviano credenziali.

`GET /api/v1/schedules` mostra fuso, espressione cron, prossima esecuzione e ultimo esito dei job configurati. Per le notifiche, `GET /api/v1/notifications` mostra le criticità Runtime correnti, gli acknowledge, gli eventi e lo stato delle consegne senza restituire credenziali SMTP. `POST /api/v1/notification-credentials` accetta `username` e `password`; `{ "delete": true }` rimuove la credenziale. `POST /api/v1/notification-verify` verifica connessione e autenticazione senza inviare posta; `POST /api/v1/notification-test` invia una mail di prova esplicitamente richiesta. Acknowledge/unacknowledge richiede `finding_id`, `fingerprint` e `acknowledged`; il fingerprint superato viene rifiutato con 409. `POST /api/v1/notifications/retry` accetta `report_id` per ritentare una consegna fallita. Anche queste richieste usano autenticazione Basic e richiedono HTTPS o un tunnel protetto.

`GET /api/v1/projects` restituisce i progetti configurati e gli ultimi risultati salvati per controlli, build, Renovate e pubblicazione, inclusi confronto delle scansioni, proposta di correzione, ultima candidata riuscita e ciclo di vita del sistema. Include un riepilogo della configurazione utile ai client senza percorsi sorgente o nomi delle credenziali e una vista con campi nominati della precedente candidata riuscita; conserva anche la rappresentazione precedente per compatibilità. La dashboard usa la vista con campi nominati quando disponibile. Un controllo senza risultati è `null`, non un esito positivo.

`GET /api/v1/status` indica se è in corso un controllo o un’altra operazione e riporta i singoli obiettivi e tipi di attività attivi; `__node__` identifica l’inventario locale.

`POST /api/v1/project-checks` accetta `{}` e avvia il controllo globale delle sorgenti e delle immagini pubbliche.

`POST /api/v1/project-operations` accetta `{"project":"nome","operation":"source"}`; le operazioni disponibili sono `source`, `image`, `renovate` e `build`. Le stesse verifiche e il blocco delle operazioni concorrenti sono condivisi con la dashboard. Per pubblicare, `POST /api/v1/publication-previews` con `{"project":"nome"}` restituisce la candidata, la destinazione e un ticket valido dieci minuti. Dopo aver verificato visibilità e candidata, `POST /api/v1/publications` richiede `{"ticket":"...","visibility_confirmed":true}`. Il ticket è monouso e la conferma ripete i controlli sulla candidata. Anche la pubblicazione avviata restituisce un identificativo operazione; il suo esito è riportato nei risultati del progetto.

Il socket Docker concede a Imageria accesso molto ampio all'host: considera attendibili gli utenti della dashboard e i Dockerfile configurati. Un Dockerfile può eseguire comandi arbitrari durante la build. I controlli delle immagini Compose, anche quando il container è fermo, leggono i metadati e i livelli dell'immagine e non la avviano. Se il tag Compose punta a un ID diverso da quello usato dal container, Imageria li mostra come immagini distinte e non attribuisce al container i risultati del tag; la scansione del tag configurato è indicata separatamente. Se manca l'immagine immutabile ma il container esiste ancora, Imageria può esportare e scansionare il suo filesystem in una directory temporanea, poi rimossa; l'export è limitato a 8 GiB, i volumi montati sono esclusi e il risultato non prova la provenienza dell'immagine. Se il container è stato rimosso o Docker ha eliminato entrambe le immagini, Imageria non lo può inventariare o scansionare; segnala il controllo come incompleto. I servizi effimeri rimossi con `--rm` non sono visibili all'inventario.

La configurazione attiva è `data/config.yaml`; `data/config.example.yaml` contiene un esempio. Lo stato è in `data/state.sqlite3`, la cache Trivy in `data/trivy-cache`. I file dei progetti locali sono sotto `data/projects`. Una configurazione modificata a mano viene riletta ai controlli successivi; nell'editor il salvataggio è rifiutato se il file è cambiato durante la modifica.

Per seguire l'attività: `docker compose logs -f imageria`. Per i test locali: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` (richiede PyYAML).
Una prova opzionale con Firefox e geckodriver verifica il caricamento autenticato, il salvataggio della configurazione, l’aggiornamento delle viste e la conferma di pubblicazione simulata su dati temporanei: `IMAGERIA_BROWSER_TEST=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_browser_integration`. Non copre ancora tutti i flussi della dashboard.
Le richieste periodiche riuscite della dashboard non vengono riportate nei log; errori e accessi normali rimangono visibili.

## Projects: dal sorgente alla pubblicazione

Ogni progetto presenta i passaggi in ordine: «Controlla sorgente» legge l'impronta locale o il branch remoto senza modificare file; «Controlla con Renovate» propone aggiornamenti senza applicarli; «Costruisci la nuova versione» clona o copia il sorgente, costruisce e scansiona la candidata; «Scansiona con Trivy» aggiorna la scansione senza pubblicare; «Rivedi prima della push» apre soltanto l'anteprima, dalla quale una seconda azione esplicita pubblica. Git pull e sincronizzazione di una copia persistente non sono ancora disponibili; per i repository remoti la build clona il branch in una directory temporanea. Il controllo globale verifica i sorgenti e le immagini pubbliche configurate, ma non esegue pull, Renovate, build o push. La scansione manuale usa la candidata corrente per ID immutabile, oppure l'immagine pubblica configurata quando non c'è una candidata corrente.

## Projects: build e confronto manuali

Un progetto Git HTTPS pubblico può dichiarare `build.context` e `build.dockerfile`, relativi alla radice del repository. Il pulsante «Costruisci la nuova versione» clona il branch in una directory temporanea, costruisce una candidata con base aggiornata e senza cache, e la scansiona con Trivy. Se esiste una scansione di riferimento riuscita, mostra vulnerabilità risolte, nuove e rimaste. L'immagine candidata rimane sul Docker host e non viene pubblicata; le candidate vecchie non vengono cancellate automaticamente. Il server Docker deve essere locale e usare `/var/run/docker.sock`.

La dashboard confronta l'ultimo commit remoto rilevato con quello realmente usato per la candidata riuscita: se differiscono, segnala «Novità disponibili» e «Da aggiornare», conservando la scansione precedente con l'indicazione del commit. Il pulsante «Costruisci la nuova versione» clona il branch al momento dell'azione; non è necessario scaricare separatamente il sorgente. Al termine viene controllato nuovamente il remoto, che potrebbe essere cambiato durante la build. Se il controllo remoto fallisce, lo stato è sconosciuto. Se la nuova build o scansione fallisce, l'ultima candidata riuscita e il suo risultato rimangono visibili insieme all'errore. I dati precedenti già sovrascritti da vecchie versioni non sono recuperabili automaticamente.

Se Trivy identifica un sistema supportato e pacchetti **OS** con una versione corretta, Imageria propone un'aggiunta al Dockerfile per aggiornare solo quei pacchetti. Usa `apk` su Alpine, `apt-get` su Debian/Ubuntu e `dnf` sulle famiglie Red Hat previste. I pacchetti applicativi, i casi senza fix indicato e le distribuzioni sconosciute non generano una proposta automatica. Il gestore pacchetti può essere assente o non funzionare, per esempio su immagini minimali: la verifica allora fallisce e non viene presentata come riuscita.

La verifica costruisce un'ulteriore immagine a partire dall'ID immutabile della candidata appena scansionata, esegue il comando proposto e la scansiona di nuovo. La dashboard mostra distribuzione, pacchetti, diff e confronto CVE tra le due immagini; non modifica il repository, non effettua commit, non pubblica e non esegue test funzionali. Un esito positivo significa solo che la build di prova e la scansione sono riuscite: verificare la riduzione delle CVE e l'eventuale presenza di nuove segnalazioni. Il diff suggerisce di aggiungere il comando allo stadio finale; una futura rebuild del Dockerfile completo potrebbe usare input diversi e non è garantita identica alla prova. Non c'è ancora un pulsante per applicare il diff; la pubblicazione usa la candidata originale, non quella di verifica della proposta.

## Projects: sorgenti directory e pubblicazione GHCR

Qui «directory sorgente locale» indica un percorso accessibile all'host Imageria, non un'immagine già in esecuzione. Per un progetto `source.type: directory` il percorso `source.path` è relativo a `data/projects`; `build.context` e `build.dockerfile` sono relativi alla radice del progetto. Imageria copia la directory in un'area temporanea, esclude `.git`, rifiuta link simbolici, calcola l'impronta di nomi, contenuti e permessi e controlla che non sia cambiata durante la copia. Poi costruisce e scansiona la candidata. L'impronta considera l'intera directory, anche file esclusi da `.dockerignore`.

Per pubblicare impostare nel progetto:

```yaml
    publish:
      image: ghcr.io/daelmaselli/samba:latest
      credential: ghcr-personale
```

La destinazione è un esempio modificabile. Nella sezione «Credenziali GHCR» della dashboard inserire nome `ghcr-personale`, utente GitHub e token classic con `write:packages`. Il token è salvato in `data/secrets` come file JSON con permessi 600, non nel YAML; la directory ha permessi 700. Non è cifrato: proteggere il volume e i backup. La dashboard attuale usa HTTP: sia la password sia il token possono essere intercettati; usare HTTPS o un tunnel SSH quando si inseriscono credenziali. Il token è inviato a `docker login` tramite stdin e la configurazione Docker temporanea viene eliminata al termine.

Dopo la build e la scansione premere «Rivedi prima della push»: questo passaggio non pubblica. La pagina seguente mostra nome immagine, tag, ID, CVE e stato del sistema operativo; evidenzia CVE gravi e distribuzioni fuori supporto. Imageria non verifica automaticamente la visibilità GHCR: il pacchetto può essere pubblico o privato e va verificato su GitHub. Solo la successiva azione esplicita «Pubblica ora su GHCR», con conferma della visibilità, avvia la push. Una candidata già pubblicata con successo sullo stesso tag è indicata come tale e non viene ripubblicata; il controllo usa solo lo storico locale, non garantisce che il tag remoto sia ancora invariato. Il comando usa l'ID dell'immagine scansionata, non ricostruisce, e impedisce la push se il sorgente o le impostazioni di build sono cambiati. Un aggiornamento concorrente dello stesso tag da un altro processo Docker non è coordinato con Imageria. I risultati della scansione non bloccano da soli la push: l'utente li valuta nella conferma. La conferma è monouso e scade dopo dieci minuti.

## Projects: controllo Renovate

Il pulsante «Controlla con Renovate» esegue Renovate 45.16.2 in un container temporaneo, con `--platform=local --dry-run=lookup`, limitandolo al manager Dockerfile. Viene inviata al container solo una copia del Dockerfile configurato; il container non riceve socket Docker, directory sorgente, token o credenziali GHCR. Per Git remoto viene prima clonata temporaneamente la versione del branch pubblico. I risultati sono mostrati in dashboard senza modificare il sorgente, creare branch, fare push o pubblicare immagini. La modalità locale di Renovate è sperimentale: la dashboard spiega gli avvisi riconosciuti e nomina le dipendenze non valutate; errori e output non riconosciuto non sono considerati assenza di aggiornamenti. La presenza di avvisi rende l'analisi parziale: nessuna proposta trovata riguarda soltanto quanto è stato effettivamente valutato. Il controllo può richiedere rete e scarica l'immagine Renovate al primo utilizzo. I risultati possono differire da un'installazione Renovate completa, perché configurazione del repository, dipendenze private e file diversi dal Dockerfile non vengono inclusi.

Per un aggiornamento di una singola istruzione `FROM` riconosciuta senza ambiguità, Imageria mostra un diff di sola lettura derivato dalla proposta Renovate; altrimenti segnala che l'anteprima non è disponibile. Il diff non è una modifica applicata né una candidata verificata. Applicazione della proposta, build e scansione automatiche delle versioni suggerite non sono ancora implementate: Trivy verifica le candidate costruite esplicitamente dall'utente.

Per monitorare una immagine pubblicata, aggiungere per esempio `image: docker.io/library/alpine:3.21`; lo scanner legge dal registry, senza bisogno del socket. Il primo download del database di Trivy può richiedere tempo. La scansione Trivy per i progetti configurati resta disponibile nelle relative azioni; per gli stack Compose locali è avviata esplicitamente tramite «Scan stack CVEs» o «Scan CVEs in all stacks».

## Runtime: stack Compose sul nodo

Runtime raccoglie i servizi Compose del nodo Imageria, raggruppati per stack. Projects è un flusso distinto: controlla i sorgenti e prepara immagini da pubblicare per l'esecuzione altrove, ma al momento è ancora prototipale. Il controllo del ciclo di vita consulta endoflife.date ed end-of-life.org. Una corrispondenza esatta prodotto/ciclo da una sola fonte è sufficiente; se entrambe riconoscono lo stesso ciclo ma discordano, la dashboard mostra la discrepanza. In caso di conflitto, una fonte che segnala la fine del supporto prevale per prudenza. La fine del supporto è rossa; la sola fine vita (EOL), se il supporto non risulta terminato, resta un suggerimento informativo come una proposta Renovate. Imageria legge l'etichetta OCI `org.opencontainers.image.version` dalla configurazione dell'immagine pubblicata per la piattaforma verificata. La usa per i tag mobili e come ripiego quando nessuna fonte riconosce il tag esatto (ad esempio un tag con suffisso di packaging); un match diretto del tag ha precedenza. Se la versione non è pubblicata o non trova corrispondenza, il ciclo resta non verificato, mentre il confronto del digest continua a rilevare eventuali pull. Per le build locali verifica la freschezza e il lifecycle delle sorgenti esterne `FROM` e `COPY --from`; un EOS verificato su una qualunque di queste sorgenti rende rosso il servizio, mentre le sorgenti non verificabili sono indicate come incerte. Una pull confermata per un’immagine da registry o un digest registrato cambiato per un’immagine locale è gialla. Un tag locale diverso dal registry, da solo, non prova che l’immagine in esecuzione vada ricostruita; senza una provenienza precisa il controllo locale è grigio. Un suggerimento Renovate per un tag più nuovo non rende da solo il servizio giallo o rosso: viene evidenziato nei dettagli e resta verde se la release attuale è supportata e aggiornata.

Trivy è un controllo separato e oneroso, avviabile manualmente per uno stack o globalmente. I risultati sono legati al digest dell'immagine: dopo una modifica d'immagine una scansione precedente non viene mostrata come corrente. «Scan missing CVEs» avvia solo le scansioni mancanti o non più valide per il digest attuale, globalmente o per il singolo stack; «Scan CVEs in all stacks» forza una nuova scansione di tutti gli stack. Le CVE critiche restano evidenziate in rosso e le altre in giallo, indipendentemente dal bollino principale; il conteggio può includere la stessa CVE in più pacchetti. Il grigio indica quale controllo essenziale non è verificabile: per le build locali, Imageria non ha trovato provenance utilizzabile collegata al manifest in esecuzione, oppure non riesce a confrontare tutti i digest registrati. Una somiglianza tra layer può suggerire una base, ma non ne conferma il digest. Il lifecycle non verificato viene segnalato nei dettagli e, da solo, non impedisce il verde se gli altri controlli essenziali sono completi. Il blu indica controlli in corso. Lo stack assume il peggior stato dei servizi: rosso, giallo, blu, grigio, verde. Una proposta di tag più recente resta informativa, non un'azione richiesta, se la versione corrente è supportata e aggiornata.

Per i servizi con immagine da registry, Renovate verifica i tag letterali nei file Compose accessibili e mostra le proposte come vecchio → nuovo, indicando il file e senza applicarle. Il confronto Skopeo del digest del tag corrente resta un controllo separato. Imageria invia al container Renovate soltanto un Compose sintetico contenente i riferimenti alle immagini, non gli altri campi, l’ambiente, i file originali o il socket Docker. Il container usa il manager `docker-compose` in modalità locale sperimentale e non riceve credenziali; i registry privati possono quindi risultare non verificabili. Un risultato parziale può contenere proposte valide, ma non dimostra l’assenza di altre novità. La dashboard mostra le proposte associate al file e non un diff completo del file originale.

Le fonti non coprono ogni prodotto o release e non sempre usano le stesse fasi o definizioni. Imageria usa alias espliciti per immagini rinominate o namespaced e corrispondenze esatte con prodotto e ciclo. La data/fase di fine supporto determina il rosso; EOL da solo è informativo e non equivale automaticamente a EOS. Se le fonti discordano, il risultato mostra la discrepanza e mantiene prudenzialmente l'eventuale segnale di fine supporto. Se nessuna fonte conferma prodotto e ciclo, il supporto resta non verificato e viene mostrato come incertezza; da solo non impedisce il verde se gli altri controlli essenziali sono completi. L'immagine `docker:…-cli` viene ricondotta al ciclo `docker-engine`, che rappresenta la famiglia di release condivisa di Docker; il catalogo non pubblica un ciclo distinto per il client CLI. Non deduciamo il ciclo di vita dalla sola distribuzione Linux contenuta nell'immagine. Fonti: [API endoflife.date](https://endoflife.date/docs/api/v1/), [API e fonti end-of-life.org](https://end-of-life.org/api/).

La riga di ogni servizio riassume il prossimo intervento individuato; aprendola, «Cosa puoi fare» distingue aggiornamenti disponibili e controlli da completare. I risultati lifecycle e i dettagli Trivy restano separati. L’interfaccia suggerisce azioni manuali: nessun pull, modifica, build o riavvio è eseguito automaticamente, e un aggiornamento non garantisce di risolvere le CVE.

Il controllo può riguardare tutti gli stack o un solo stack; nel secondo caso i risultati degli altri restano invariati e il messaggio indica esplicitamente quale stack è stato controllato. I risultati prodotti con vecchi metodi di confronto non sono affidabili: la riga invita a ripetere il controllo anziché presentare come certo un vecchio aggiornamento. Docker individua i container e, se disponibile, indica tramite l’identità dell’immagine se essa è stata costruita localmente o scaricata. Compose, quando i file sono accessibili, risolve la configurazione dei servizi e i percorsi dei Dockerfile. La configurazione corrente può essere cambiata dopo l'avvio del container: non dimostra da sola come sia stata costruita l'immagine in esecuzione. Il rilevamento è un'istantanea; dopo un pull o una ricreazione occorre eseguire un nuovo controllo. Non sono eseguiti pull, modifiche ai file Compose, build, push, ricreazioni o riavvii. Le immagini condivise sono scansionate una volta per controllo. Il controllo globale completa prima i confronti Skopeo, poi i controlli lifecycle e infine le analisi Renovate, che forniscono suggerimenti. Trivy può richiedere rete e tempo per aggiornare il database.

Per leggere file Compose e Dockerfile esterni al volume dati serve un accesso aggiuntivo, limitato alla directory autorizzata: `docker-compose.stacks.example.yml` mostra un override da copiare e adattare come `docker-compose.stacks.yml`. Il montaggio è in sola lettura ma rende comunque accessibili a Imageria tutti i file sotto la directory scelta, inclusi eventuali segreti. I percorsi Compose nei metadati Docker sono percorsi host: il mount deve conservarli identici nel container (per esempio `/root/docker/example-stack:/root/docker/example-stack:ro`) e `IMAGERIA_STACKS_ROOT` deve indicare quella stessa radice (`/root/docker/example-stack`). Montare la directory su un alias come `/data/projects/example-stack` non basta, perché Imageria non può associare automaticamente i due percorsi. È possibile autorizzare più stack montando ciascuna directory sotto lo stesso percorso host e impostando la radice comune, per esempio `/root/docker`. Montare uno stack non autorizza automaticamente gli altri. Evita di montare la directory dei dati di Imageria sopra `/data/projects`, perché il mount nasconderebbe i dati già presenti nel volume. Senza override il container legge soltanto `/data/projects`: per gli stack esterni il Dockerfile resta inaccessibile a Renovate. L’immagine Imageria non imposta un utente diverso da `root`: i permessi `700` di `/root` non bloccano da soli il processo; se viene configurato un utente non root, invece, non potrà attraversare `/root`. Il dettaglio del controllo distingue ora percorsi fuori dalla radice autorizzata, file mancanti o non leggibili, errori di risoluzione Compose e Dockerfile non accessibili. L’origine dell’immagine può essere riconosciuta dai metadati Docker anche senza file Compose; se tali metadati sono assenti o ambigui resta non verificata. Inventario e Trivy rimangono disponibili. Non aggiungere l'override alla versione Git se contiene percorsi privati. File Compose multipli, inclusioni, variabili o contesti esterni possono rendere il controllo incompleto; non vengono mostrati come assenza di aggiornamenti.

I file multipli sono controllati nell’ordine segnalato da Compose, verificando che l’immagine letterale coincida con quella effettivamente risolta. Se il riferimento contiene variabili, usa `include` o `extends`, i file non sono accessibili, la configurazione risolta non coincide, Renovate non riconosce il tag oppure la configurazione cambia durante l’analisi, il risultato è non verificato o parziale, mai «nessuna novità». Anche un tag come `latest` può non essere confrontabile con altre versioni da Renovate: Skopeo continua comunque a controllare il digest del tag corrente. Se il riferimento configurato differisce da quello del container rilevato, la proposta è segnalata come parziale. Le modifiche ai Compose richiedono un’azione manuale esterna; Imageria non modifica file né riavvia servizi.

Per i servizi con `build`, Renovate analizza una copia isolata del Dockerfile e propone tag più recenti, con diff quando riconosciuto; non modifica file. Separatamente, Skopeo confronta i digest per piattaforma dei riferimenti letterali esterni `FROM` e `COPY --from` con la cache locale e indica se una build futura dovrebbe usare `--pull`; questo non dimostra quale digest abbia prodotto il container attuale. Per l’immagine che Docker identifica come costruita localmente, Imageria consulta, mediante l’API Docker 1.55 o successiva, le attestazioni SLSA legate al manifest in esecuzione e confronta i digest delle dipendenze registrate. Solo un digest registrato cambiato può generare una proposta di rebuild. Se la provenance manca o l’identificazione si basa solo su una corrispondenza probabile dei layer, il controllo essenziale è grigio e non dichiara che la rebuild serva. La firma della provenance non è verificata; può includere immagini usate in stadi diversi da quello finale. Imageria non mostra né salva gli statement completi, soltanto i riferimenti e i digest immagine riconosciuti.

Se la provenienza non è disponibile o non è collegabile al manifest in esecuzione, Docker confronta gli strati dell'immagine con quelli delle immagini locali con tag della stessa piattaforma. Mostra le corrispondenze con la sequenza iniziale più lunga come «base probabile», non come identificazione certa del FROM o prova che il tag sia attuale. Se non ci sono corrispondenze o il controllo non riesce, la provenienza resta non identificabile/non verificata; se il Dockerfile dichiara input immagine esterni, questo rende grigio il controllo essenziale: i layer indicano soltanto una possibile base e non autorizzano un avviso di rebuild. Le immagini che Docker identifica come scaricate e quelle la cui origine effettiva non è confermata non eseguono questi controlli, anche se la configurazione Compose corrente descrive una build. L’identità può mancare nelle versioni precedenti del daemon o essere ambigua se riporta sia build sia pull. Non si presume che un'immagine con build locale debba essere pubblicata.

Per le immagini da registry, Skopeo confronta identità dello stesso tipo: digest manifest/index quando coincidono, altrimenti confronta i digest delle configurazioni delle immagini per la piattaforma selezionata. Se Docker ha rimosso i tag e i RepoDigests dell’immagine ancora in uso, Imageria può usare il manifest insieme all’origine del pull confermata dal daemon, solo se corrisponde al repository richiesto. Se la vecchia immagine usa un manifest/index, il manifest precedente deve essere ancora consultabile: altrimenti il confronto è non verificato. Il confronto non propone nuovi tag e, per riferimenti fissati a digest, controlla il digest fissato. I risultati registrati con il precedente metodo non sono considerati validi fino a un nuovo controllo. Registry privati o non raggiungibili, piattaforme ambigue, immagini non disponibili e sorgenti non accessibili restano non verificati. L'accesso ai registry è **anonimo**, anche se sono salvate credenziali GHCR per la pubblicazione. Le richieste Skopeo non già in cache partono a intervalli di almeno 1 secondo su Docker Hub e sugli altri host; a ogni rate limit l'intervallo aumenta di un secondo fino a 60 e dopo cinque richieste riuscite si riduce di un secondo verso il valore iniziale. I risultati identici vengono riutilizzati nell'intero controllo, anche tra stack e sorgenti di build, ma la cache non persiste tra controlli o riavvii. Per rate limit diversi dalla quota pull, la coda delle richieste all'host si mette in pausa da un minuto fino a 15, la stessa query viene ritentata fino a due volte e poi la coda riprende. Se Docker Hub segnala quota pull esaurita, Imageria non ritenta la query e salta ulteriori richieste anonime all'host per sei ore. Le risposte già in cache restano utilizzabili.

Trivy scansiona l'immagine locale usata dal container, non quella eventualmente disponibile nel registry. Per immagini runtime non più presenti localmente può esportare il filesystem del container, escludendo i volumi montati; questa scansione non descrive più i layer originali. I risultati Trivy vengono conservati soltanto quando l'ID immutabile dell'immagine è lo stesso e non vengono attribuiti a una nuova immagine.

## Limiti operativi

Il controllo directory non interpreta `.dockerignore` ed esclude `.git`; non descrive necessariamente gli input effettivi di una build. Per le directory locali il primo controllo riuscito stabilisce un riferimento. Si può eseguire una sola operazione di controllo/build alla volta. Le prove sono in gran parte simulate: verificare su una installazione reale prima di affidarle operazioni importanti.

## Pubblicazione

Prima di distribuire screenshot o release, segui la [verifica di riservatezza](PUBLISHING.md), che copre file, cronologia Git, metadati e dettagli dell’infrastruttura.

## Licenza

Il codice di Imageria è distribuito secondo la GNU Affero General Public License, versione 3 o successiva (`AGPL-3.0-or-later`); vedi [LICENSE](LICENSE). È consentito l’uso commerciale nel rispetto dei termini della licenza. I componenti di terze parti mantengono le rispettive licenze.
