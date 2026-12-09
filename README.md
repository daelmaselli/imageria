# Imageria

Imageria è un coordinatore self-hosted per la manutenzione delle immagini container: collega sorgenti, controlli, build e registry indipendenti. Git, Trivy e Docker/BuildKit restano gli strumenti che eseguono il lavoro; Imageria conserva lo stato, spiega perché agire e presenta i passaggi in una dashboard. Non è limitato a immagini in esecuzione o a un singolo servizio Git/registry.

La separazione fra core, API e dashboard è completata; [ARCHITECTURE-PLAN.md](ARCHITECTURE-PLAN.md) riassume i confini e le verifiche. Le funzionalità previste ma non ancora disponibili sono raccolte nella [roadmap](ROADMAP.md).

## Anteprima

**Dashboard attuale — nodo locale.** Schermata acquisita con Firefox usando solo dati sintetici del test, senza informazioni dell’installazione o credenziali reali.

![Dashboard attuale: inventario del nodo locale con stati e riepiloghi CVE](docs/images/dashboard-local.png)

**Dashboard attuale — progetti.** Controlli, build, scansione e confronto della candidata.

![Dashboard attuale: vista progetti e operazioni](docs/images/dashboard-projects.png)

**Mockup della direzione prevista.** Rappresenta le iniziative della [roadmap](ROADMAP.md): più nodi, notifiche, CLI e client accessibile senza JavaScript. È un concept, non una schermata di funzionalità già disponibili.

![Mockup concettuale della futura dashboard Imageria, con più nodi, notifiche, CLI e client senza JavaScript](docs/images/roadmap-concept.png)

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
| API HTTP | Contratto stabile v1 per inventario, configurazione, credenziali e avvio delle operazioni; la dashboard usa le API per controlli, build, configurazione, credenziali e anteprima/conferma pubblicazione quando JavaScript è disponibile; la dashboard carica configurazione, progetti e nodo locale dalle API; una pagina alternativa generata sul server resta disponibile senza JavaScript |
| YAML modificabile da web o disco, con controllo conflitti | Disponibile come editor testuale; un file non valido sospende i controlli |
| Controllo variazioni directory locale e branch Git HTTPS pubblico | Disponibile; il branch è confrontato con il commit della candidata riuscita; per le directory resta la baseline iniziale |
| Scansione Trivy immagine pubblica o candidata locale | Disponibile; risultati nell'archivio locale |
| Build manuale da Git HTTPS pubblico o directory locale e nuova scansione | Disponibile; nessun test funzionale automatico |
| Confronto delle CVE rispetto alla precedente scansione riuscita | Disponibile per l'ultima prova, se è presente un riferimento; confronta coppie CVE/pacchetto |
| Proposta e verifica delle correzioni dei pacchetti OS | Prototipo per Alpine, Debian, Ubuntu, Red Hat, Rocky e AlmaLinux; verifica su immagine separata, non applica il diff |
| Push manuale GHCR | Disponibile con anteprima e conferma esplicita, della candidata scansionata; visibilità da verificare su GitHub |
| Applicazione proposte, modifiche automatiche, commit/push Git | Non implementati |
| Repository privati, registry privati diversi da GHCR e gestione avanzata segreti | Non implementati |
| Renovate: controllo manuale delle dipendenze del Dockerfile | Disponibile in modalità locale sperimentale, sola lettura; mostra proposte, non le applica né le verifica automaticamente |
| Inventario degli stack Compose locali, controlli per singolo stack o globali | Disponibile in sola lettura per container Compose attivi e fermi ancora presenti su Docker; risolve anche il nome predefinito `<progetto>-<servizio>` per le build senza `image:` e distingue l'ID runtime dal riferimento configurato |
| Ciclo di supporto di immagini e basi | endoflife.date, end-of-life.org e Upcoming EoL; basta un match esatto, le discrepanze tra match sono mostrate e un EOS segnalato prevale per prudenza |
| Scansione CVE degli stack Compose locali | Trivy si avvia manualmente, per singolo stack o per tutti gli stack; non determina il colore principale |
| Immagini usate da build locale | Confronta tag letterali `FROM` e immagini esterne `COPY --from` con le copie locali; se il digest registry per piattaforma è diverso, consiglia la build con `--pull`. Se l'analisi di Renovate propone un tag alternativo, lo segnala per revisione. Argomenti, piattaforme o riferimenti non risolti restano incompleti. Il confronto non prova quale base abbia prodotto l'immagine in esecuzione; la provenienza SLSA resta separata, con ripiego probabilistico sugli strati locali |
| Monitoraggio automatico `FROM`, Git interno ai Dockerfile, script custom | Non implementati |
| Configurazione guidata, storico completo, notifiche, politiche automatiche | Non implementati |
| Build da repository Git locali e worker remoti | Non implementati |

Valori storici non validi relativi al supporto del sistema operativo vengono trattati come sconosciuti e non come una verifica riuscita.

Il riepilogo dei controlli per immagini remote e build locali, dei componenti coinvolti, dei colori e dei limiti è in [NODE-CHECKS.md](NODE-CHECKS.md).

Il confronto è riferito all'ultima scansione registrata e non prova che una CVE sia definitivamente risolta; può risentire dei cambiamenti nel database di Trivy. Non si può ancora approvare l'applicazione di un diff dall'interfaccia. Se si cambia sorgente o configurazione mantenendo il nome del progetto, la baseline può non essere più confrontabile e va trattata con cautela.

## Struttura del progetto

I moduli del core sono in `core/`, quelli dell’API in `api/` e quelli della dashboard in `dashboard/`. Le risorse del browser sono in `web/`, il contratto OpenAPI in `schema/` e i test in `tests/`. Il punto di avvio `app.py` e i file Docker restano nella directory principale. La configurazione e i dati attivi restano in `data/`.

## Traduzioni

La dashboard JavaScript usa l’inglese per impostazione predefinita. Il modello gettext si rigenera con `python3 tools/extract_translations.py`; l’estrazione controlla tutte le stringhe visibili registrate e il test Firefox copre gli stati dinamici rappresentativi. La pagina compatibile senza JavaScript resta in inglese. I diagnostici già salvati restano nella lingua originale. Non sono ancora forniti cataloghi tradotti.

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

La dashboard è disponibile sulla porta pubblicata `8098` del server Docker, se il nome host risolve e la porta è raggiungibile. Al primo avvio genera la password in `data/dashboard-password` (permessi 600); il nome utente è `imageria`. Per leggere la password: `cat data/dashboard-password`. L'accesso usa autenticazione HTTP Basic: senza HTTPS la password viaggia in chiaro; usa una rete fidata oppure configura un proxy HTTPS prima di esporla su reti non fidate.

`GET /api/v1/stacks` restituisce in JSON l'ultimo inventario locale, con nomi dei campi in inglese e stato derivato dagli stessi criteri della dashboard, lifecycle, digest e proposte di aggiornamento. Il parametro `?details=true` include anche percorsi Compose, risultati Trivy e dettagli necessari per le azioni consigliate; l’endpoint richiede autenticazione. `POST /api/v1/node-checks` accetta un oggetto JSON vuoto per controllare tutti gli stack, oppure `{"stack":"nome"}` per uno stack già rilevato. `POST /api/v1/node-scans` avvia invece Trivy manualmente su tutti gli stack o sullo stack indicato. Entrambi restituiscono 202 se avviati, 409 se un'operazione è già in corso e 404 se lo stack non è noto. Il risultato è consultabile nell'inventario. I controlli restituiscono un `operation_id` consultabile con `GET /api/v1/operations/{id}`. `finished` indica che il worker è terminato, non che tutti i controlli siano riusciti: consultare i risultati. Le operazioni ancora in corso al riavvio sono segnate `interrupted`. Anche i controlli pianificati sono registrati quando iniziano; `GET /api/v1/operations` mostra le 100 operazioni più recenti, senza registrare i cicli inattivi. I moduli alternativi senza JavaScript richiedono un token di sessione per le operazioni di scrittura. Le API usano le stesse credenziali Basic della dashboard. I risultati di ogni risposta sono letti da un’istantanea coerente del database. Il contratto OpenAPI v1 è disponibile autenticandosi su `/api/v1/openapi.json`. Gli errori di archiviazione sono restituiti come risposte JSON 503, senza dettagli del database; percorsi API sconosciuti e origini non autorizzate restituiscono anch’essi errori JSON strutturati. Non è ancora disponibile autenticazione dedicata ai client.

L’API è versionata nel percorso `/api/v1` e segue il contratto stabile 1.0: i client devono tollerare campi aggiuntivi e valori `null` documentati e non assumere che un controllo mancante sia riuscito. I campi, i significati, i codici HTTP e i codici di errore esistenti restano compatibili all’interno di v1; una modifica incompatibile richiede un nuovo percorso versionato. I timestamp documentati sono in secondi Unix. Le API usano l’utente `imageria` e la stessa password Basic della dashboard, senza ruoli o credenziali separate; una richiesta senza credenziali valide riceve 401. Le richieste di scrittura con intestazione `Origin` di un host diverso sono rifiutate. Basic non cifra le credenziali: per client remoti usare HTTPS o un tunnel protetto. L’OpenAPI distribuito descrive il contratto v1.

`GET /api/v1/configuration` restituisce il contenuto YAML e una revisione; `POST` allo stesso percorso accetta `content` e `revision`, valida il file e rifiuta con 409 una revisione superata. La configurazione non deve contenere segreti.

`POST /api/v1/credentials` salva una credenziale GHCR tramite i campi JSON `name`, `username` e `token`. La risposta non restituisce il token. Come per la dashboard, usare HTTPS o un tunnel protetto quando si inviano credenziali.

`GET /api/v1/projects` restituisce i progetti configurati e gli ultimi risultati salvati per controlli, build, Renovate e pubblicazione, inclusi confronto delle scansioni, proposta di correzione, ultima candidata riuscita e ciclo di vita del sistema. Include un riepilogo della configurazione utile ai client senza percorsi sorgente o nomi delle credenziali e una vista con campi nominati della precedente candidata riuscita; conserva anche la rappresentazione precedente per compatibilità. La dashboard usa la vista con campi nominati quando disponibile. Un controllo senza risultati è `null`, non un esito positivo.

`GET /api/v1/status` indica se è in corso un controllo o un’altra operazione e riporta i singoli obiettivi e tipi di attività attivi; `__node__` identifica l’inventario locale.

`POST /api/v1/project-checks` accetta `{}` e avvia il controllo globale delle sorgenti e delle immagini pubbliche.

`POST /api/v1/project-operations` accetta `{"project":"nome","operation":"source"}`; le operazioni disponibili sono `source`, `image`, `renovate` e `build`. Le stesse verifiche e il blocco delle operazioni concorrenti sono condivisi con la dashboard. Per pubblicare, `POST /api/v1/publication-previews` con `{"project":"nome"}` restituisce la candidata, la destinazione e un ticket valido dieci minuti. Dopo aver verificato visibilità e candidata, `POST /api/v1/publications` richiede `{"ticket":"...","visibility_confirmed":true}`. Il ticket è monouso e la conferma ripete i controlli sulla candidata. Anche la pubblicazione avviata restituisce un identificativo operazione; il suo esito è riportato nei risultati del progetto.

Il socket Docker concede a Imageria accesso molto ampio all'host: considera attendibili gli utenti della dashboard e i Dockerfile configurati. Un Dockerfile può eseguire comandi arbitrari durante la build. I controlli delle immagini Compose, anche quando il container è fermo, leggono i metadati e i livelli dell'immagine e non la avviano. Se il tag Compose punta a un ID diverso da quello usato dal container, Imageria li mostra come immagini distinte e non attribuisce al container i risultati del tag; la scansione del tag configurato è indicata separatamente. Se manca l'immagine immutabile ma il container esiste ancora, Imageria può esportare e scansionare il suo filesystem in una directory temporanea, poi rimossa; l'export è limitato a 8 GiB, i volumi montati sono esclusi e il risultato non prova la provenienza dell'immagine. Se il container è stato rimosso o Docker ha eliminato entrambe le immagini, Imageria non lo può inventariare o scansionare; segnala il controllo come incompleto. I servizi effimeri rimossi con `--rm` non sono visibili all'inventario.

La configurazione attiva è `data/config.yaml`; `data/config.example.yaml` contiene un esempio. Lo stato è in `data/state.sqlite3`, la cache Trivy in `data/trivy-cache`. I file dei progetti locali sono sotto `data/projects`. Una configurazione modificata a mano viene riletta ai controlli successivi; nell'editor il salvataggio è rifiutato se il file è cambiato durante la modifica.

Per seguire l'attività: `docker compose logs -f imageria`. Per i test locali: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` (richiede PyYAML).
Una prova opzionale con Firefox e geckodriver verifica il caricamento autenticato, il salvataggio della configurazione, il ripiego senza JavaScript, l’aggiornamento delle viste e la conferma di pubblicazione simulata su dati temporanei: `IMAGERIA_BROWSER_TEST=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests.test_browser_integration`. Non copre ancora tutti i flussi della dashboard.
Le richieste periodiche riuscite della dashboard non vengono riportate nei log; errori e accessi normali rimangono visibili.

## Azioni della dashboard

Ogni progetto presenta i passaggi in ordine: «Controlla sorgente» legge l'impronta locale o il branch remoto senza modificare file; «Controlla con Renovate» propone aggiornamenti senza applicarli; «Costruisci la nuova versione» clona o copia il sorgente, costruisce e scansiona la candidata; «Scansiona con Trivy» aggiorna la scansione senza pubblicare; «Rivedi prima della push» apre soltanto l'anteprima, dalla quale una seconda azione esplicita pubblica. Git pull e sincronizzazione di una copia persistente non sono ancora disponibili; per i repository remoti la build clona il branch in una directory temporanea. Il controllo globale verifica i sorgenti e le immagini pubbliche configurate, ma non esegue pull, Renovate, build o push. La scansione manuale usa la candidata corrente per ID immutabile, oppure l'immagine pubblica configurata quando non c'è una candidata corrente.

## Build e confronto manuali

Un progetto Git HTTPS pubblico può dichiarare `build.context` e `build.dockerfile`, relativi alla radice del repository. Il pulsante «Costruisci la nuova versione» clona il branch in una directory temporanea, costruisce una candidata con base aggiornata e senza cache, e la scansiona con Trivy. Se esiste una scansione di riferimento riuscita, mostra vulnerabilità risolte, nuove e rimaste. L'immagine candidata rimane sul Docker host e non viene pubblicata; le candidate vecchie non vengono cancellate automaticamente. Il server Docker deve essere locale e usare `/var/run/docker.sock`.

La dashboard confronta l'ultimo commit remoto rilevato con quello realmente usato per la candidata riuscita: se differiscono, segnala «Novità disponibili» e «Da aggiornare», conservando la scansione precedente con l'indicazione del commit. Il pulsante «Costruisci la nuova versione» clona il branch al momento dell'azione; non è necessario scaricare separatamente il sorgente. Al termine viene controllato nuovamente il remoto, che potrebbe essere cambiato durante la build. Se il controllo remoto fallisce, lo stato è sconosciuto. Se la nuova build o scansione fallisce, l'ultima candidata riuscita e il suo risultato rimangono visibili insieme all'errore. I dati precedenti già sovrascritti da vecchie versioni non sono recuperabili automaticamente.

Se Trivy identifica un sistema supportato e pacchetti **OS** con una versione corretta, Imageria propone un'aggiunta al Dockerfile per aggiornare solo quei pacchetti. Usa `apk` su Alpine, `apt-get` su Debian/Ubuntu e `dnf` sulle famiglie Red Hat previste. I pacchetti applicativi, i casi senza fix indicato e le distribuzioni sconosciute non generano una proposta automatica. Il gestore pacchetti può essere assente o non funzionare, per esempio su immagini minimali: la verifica allora fallisce e non viene presentata come riuscita.

La verifica costruisce un'ulteriore immagine a partire dall'ID immutabile della candidata appena scansionata, esegue il comando proposto e la scansiona di nuovo. La dashboard mostra distribuzione, pacchetti, diff e confronto CVE tra le due immagini; non modifica il repository, non effettua commit, non pubblica e non esegue test funzionali. Un esito positivo significa solo che la build di prova e la scansione sono riuscite: verificare la riduzione delle CVE e l'eventuale presenza di nuove segnalazioni. Il diff suggerisce di aggiungere il comando allo stadio finale; una futura rebuild del Dockerfile completo potrebbe usare input diversi e non è garantita identica alla prova. Non c'è ancora un pulsante per applicare il diff; la pubblicazione usa la candidata originale, non quella di verifica della proposta.

## Directory locali e pubblicazione GHCR

Per un progetto `source.type: directory` il percorso `source.path` è relativo a `data/projects`; `build.context` e `build.dockerfile` sono relativi alla radice del progetto. Imageria copia la directory in un'area temporanea, esclude `.git`, rifiuta link simbolici, calcola l'impronta di nomi, contenuti e permessi e controlla che non sia cambiata durante la copia. Poi costruisce e scansiona la candidata. L'impronta considera l'intera directory, anche file esclusi da `.dockerignore`.

Per pubblicare impostare nel progetto:

```yaml
    publish:
      image: ghcr.io/daelmaselli/samba:latest
      credential: ghcr-personale
```

La destinazione è un esempio modificabile. Nella sezione «Credenziali GHCR» della dashboard inserire nome `ghcr-personale`, utente GitHub e token classic con `write:packages`. Il token è salvato in `data/secrets` come file JSON con permessi 600, non nel YAML; la directory ha permessi 700. Non è cifrato: proteggere il volume e i backup. La dashboard attuale usa HTTP: sia la password sia il token possono essere intercettati; usare HTTPS o un tunnel SSH quando si inseriscono credenziali. Il token è inviato a `docker login` tramite stdin e la configurazione Docker temporanea viene eliminata al termine.

Dopo la build e la scansione premere «Rivedi prima della push»: questo passaggio non pubblica. La pagina seguente mostra nome immagine, tag, ID, CVE e stato del sistema operativo; evidenzia CVE gravi e distribuzioni fuori supporto. Imageria non verifica automaticamente la visibilità GHCR: il pacchetto può essere pubblico o privato e va verificato su GitHub. Solo la successiva azione esplicita «Pubblica ora su GHCR», con conferma della visibilità, avvia la push. Una candidata già pubblicata con successo sullo stesso tag è indicata come tale e non viene ripubblicata; il controllo usa solo lo storico locale, non garantisce che il tag remoto sia ancora invariato. Il comando usa l'ID dell'immagine scansionata, non ricostruisce, e impedisce la push se il sorgente o le impostazioni di build sono cambiati. Un aggiornamento concorrente dello stesso tag da un altro processo Docker non è coordinato con Imageria. I risultati della scansione non bloccano da soli la push: l'utente li valuta nella conferma. La conferma è monouso e scade dopo dieci minuti.

## Controllo Renovate

Il pulsante «Controlla con Renovate» esegue Renovate 45.16.2 in un container temporaneo, con `--platform=local --dry-run=lookup`, limitandolo al manager Dockerfile. Viene inviata al container solo una copia del Dockerfile configurato; il container non riceve socket Docker, directory sorgente, token o credenziali GHCR. Per Git remoto viene prima clonata temporaneamente la versione del branch pubblico. I risultati sono mostrati in dashboard senza modificare il sorgente, creare branch, fare push o pubblicare immagini. La modalità locale di Renovate è sperimentale: la dashboard spiega gli avvisi riconosciuti e nomina le dipendenze non valutate; errori e output non riconosciuto non sono considerati assenza di aggiornamenti. La presenza di avvisi rende l'analisi parziale: nessuna proposta trovata riguarda soltanto quanto è stato effettivamente valutato. Il controllo può richiedere rete e scarica l'immagine Renovate al primo utilizzo. I risultati possono differire da un'installazione Renovate completa, perché configurazione del repository, dipendenze private e file diversi dal Dockerfile non vengono inclusi.

Per un aggiornamento di una singola istruzione `FROM` riconosciuta senza ambiguità, Imageria mostra un diff di sola lettura derivato dalla proposta Renovate; altrimenti segnala che l'anteprima non è disponibile. Il diff non è una modifica applicata né una candidata verificata. Applicazione della proposta, build e scansione automatiche delle versioni suggerite non sono ancora implementate: Trivy verifica le candidate costruite esplicitamente dall'utente.

Per monitorare una immagine pubblicata, aggiungere per esempio `image: docker.io/library/alpine:3.21`; lo scanner legge dal registry, senza bisogno del socket. Il primo download del database di Trivy può richiedere tempo. La scansione Trivy per i progetti configurati resta disponibile nelle relative azioni; per gli stack Compose locali è avviata esplicitamente tramite «Scan stack CVEs» o «Scan CVEs in all stacks».

## Stack Compose del nodo locale

La dashboard è divisa in «Local» (stack del nodo) e «Remote» (progetti, configurazione e credenziali). In Local i servizi sono raggruppati per stack espandibili. Il controllo del ciclo di vita consulta endoflife.date, end-of-life.org e Upcoming EoL. Una corrispondenza esatta prodotto/ciclo da una sola fonte è sufficiente; se le fonti che trovano lo stesso ciclo discordano, la dashboard lo segnala e mostra ogni risultato. In caso di conflitto, una fonte che segnala la fine del supporto prevale per prudenza. La fine del supporto è rossa; la sola fine vita (EOL), se il supporto non risulta terminato, resta un suggerimento informativo come una proposta Renovate. Per i registry confronta anche l'immagine in esecuzione con il tag corrente; per le build locali verifica le sorgenti esterne `FROM` e `COPY --from` e se serve una rebuild con o senza `--pull`. Una pull o rebuild necessaria sullo stesso tag è gialla. Un suggerimento Renovate per un tag più nuovo non rende da solo il servizio giallo o rosso: viene evidenziato nei dettagli e resta verde se la release attuale è supportata e aggiornata.

Trivy è un controllo separato e oneroso, avviabile manualmente per uno stack o globalmente. Le CVE critiche restano evidenziate in rosso e le altre in giallo, indipendentemente dal bollino principale; il conteggio può includere la stessa CVE in più pacchetti. Il grigio indica che manca una corrispondenza affidabile prodotto/tag/data oppure che identità, registry o sorgenti di build non sono verificabili. Il blu indica controlli in corso. Lo stack assume il peggior stato dei servizi: rosso, giallo, blu, grigio, verde. Una proposta di tag più recente resta informativa, non un'azione richiesta, se la versione corrente è supportata e aggiornata.

Per i servizi con immagine da registry, Renovate verifica i tag letterali nei file Compose accessibili e mostra le proposte come vecchio → nuovo, indicando il file e senza applicarle. Il confronto Skopeo del digest del tag corrente resta un controllo separato. Imageria invia al container Renovate soltanto un Compose sintetico contenente i riferimenti alle immagini, non gli altri campi, l’ambiente, i file originali o il socket Docker. Il container usa il manager `docker-compose` in modalità locale sperimentale e non riceve credenziali; i registry privati possono quindi risultare non verificabili. Un risultato parziale può contenere proposte valide, ma non dimostra l’assenza di altre novità. La dashboard mostra le proposte associate al file e non un diff completo del file originale.

Le fonti non coprono ogni prodotto o release e non sempre usano le stesse fasi o definizioni. Imageria usa alias espliciti per immagini rinominate o namespaced e corrispondenze esatte con prodotto e ciclo. La data/fase di fine supporto determina il rosso; EOL da solo è informativo e non equivale automaticamente a EOS. Se le fonti discordano, il risultato mostra la discrepanza e mantiene prudenzialmente l'eventuale segnale di fine supporto. Se nessuna fonte conferma prodotto e ciclo, il supporto resta non verificato e lo stato grigio. Il CSV pubblico di Upcoming EoL viene conservato in `/data/cache` e aggiornato al controllo solo se supera 36 ore; se il download fallisce, una copia fino a sette giorni viene usata con un avviso visibile. Upcoming EoL dichiara uso non commerciale e interno all'organizzazione e richiede attribuzione se i dati vengono ripubblicati: la relativa fonte è mostrata nei dettagli. Non deduciamo il ciclo di vita dalla sola distribuzione Linux contenuta nell'immagine. Fonti: [API endoflife.date](https://endoflife.date/docs/api/v1/), [API e fonti end-of-life.org](https://end-of-life.org/api/), [dati aggiuntivi Upcoming EoL](https://www.upcomingeol.com/more-data).

La riga di ogni servizio riassume il prossimo intervento individuato; aprendola, «Cosa puoi fare» distingue aggiornamenti disponibili e controlli da completare. I risultati lifecycle e i dettagli Trivy restano separati. L’interfaccia suggerisce azioni manuali: nessun pull, modifica, build o riavvio è eseguito automaticamente, e un aggiornamento non garantisce di risolvere le CVE.

Il controllo può riguardare tutti gli stack o un solo stack; nel secondo caso i risultati degli altri restano invariati e il messaggio indica esplicitamente quale stack è stato controllato. I risultati prodotti con vecchi metodi di confronto non sono affidabili: la riga invita a ripetere il controllo anziché presentare come certo un vecchio aggiornamento. Docker individua i container e, se disponibile, indica tramite l’identità dell’immagine se essa è stata costruita localmente o scaricata. Compose, quando i file sono accessibili, risolve la configurazione dei servizi e i percorsi dei Dockerfile. La configurazione corrente può essere cambiata dopo l'avvio del container: non dimostra da sola come sia stata costruita l'immagine in esecuzione. Il rilevamento è un'istantanea; dopo un pull o una ricreazione occorre eseguire un nuovo controllo. Non sono eseguiti pull, modifiche ai file Compose, build, push, ricreazioni o riavvii. Le immagini condivise sono scansionate una volta per controllo. Trivy può richiedere rete e tempo per aggiornare il database.

Per leggere file Compose e Dockerfile esterni al volume dati serve un accesso aggiuntivo, limitato alla directory autorizzata: `docker-compose.stacks.example.yml` mostra un override da copiare e adattare come `docker-compose.stacks.yml`. Il montaggio è in sola lettura ma rende comunque accessibili a Imageria tutti i file sotto la directory scelta, inclusi eventuali segreti. I percorsi Compose nei metadati Docker sono percorsi host: il mount deve conservarli identici nel container (per esempio `/root/docker/example-stack:/root/docker/example-stack:ro`) e `IMAGERIA_STACKS_ROOT` deve indicare quella stessa radice (`/root/docker/example-stack`). Montare la directory su un alias come `/data/projects/example-stack` non basta, perché Imageria non può associare automaticamente i due percorsi. È possibile autorizzare più stack montando ciascuna directory sotto lo stesso percorso host e impostando la radice comune, per esempio `/root/docker`. Montare uno stack non autorizza automaticamente gli altri. Evita di montare la directory dei dati di Imageria sopra `/data/projects`, perché il mount nasconderebbe i dati già presenti nel volume. Senza override il container legge soltanto `/data/projects`: per gli stack esterni il Dockerfile resta inaccessibile a Renovate. L’immagine Imageria non imposta un utente diverso da `root`: i permessi `700` di `/root` non bloccano da soli il processo; se viene configurato un utente non root, invece, non potrà attraversare `/root`. Il dettaglio del controllo distingue ora percorsi fuori dalla radice autorizzata, file mancanti o non leggibili, errori di risoluzione Compose e Dockerfile non accessibili. L’origine dell’immagine può essere riconosciuta dai metadati Docker anche senza file Compose; se tali metadati sono assenti o ambigui resta non verificata. Inventario e Trivy rimangono disponibili. Non aggiungere l'override alla versione Git se contiene percorsi privati. File Compose multipli, inclusioni, variabili o contesti esterni possono rendere il controllo incompleto; non vengono mostrati come assenza di aggiornamenti.

I file multipli sono controllati nell’ordine segnalato da Compose, verificando che l’immagine letterale coincida con quella effettivamente risolta. Se il riferimento contiene variabili, usa `include` o `extends`, i file non sono accessibili, la configurazione risolta non coincide, Renovate non riconosce il tag oppure la configurazione cambia durante l’analisi, il risultato è non verificato o parziale, mai «nessuna novità». Anche un tag come `latest` può non essere confrontabile con altre versioni da Renovate: Skopeo continua comunque a controllare il digest del tag corrente. Se il riferimento configurato differisce da quello del container rilevato, la proposta è segnalata come parziale. Le modifiche ai Compose richiedono un’azione manuale esterna; Imageria non modifica file né riavvia servizi.

Per i servizi con `build`, Renovate analizza una copia isolata del Dockerfile e propone tag più recenti, con diff quando riconosciuto; non modifica file. Separatamente, Skopeo confronta i digest per piattaforma dei riferimenti letterali esterni `FROM` e `COPY --from` con le copie locali e indica se la prossima build deve usare `--pull`. Questo controllo parla dei possibili input della prossima build: non dimostra quale immagine abbia prodotto il container attuale. Un suggerimento Renovate può essere incompleto senza annullare un confronto Skopeo riuscito; una proposta trovata è evidenziata nella riga ma non cambia da sola il colore: il servizio resta verde quando i controlli essenziali sono completi e non serve una pull o rebuild. Un tag più recente non significa necessariamente che il digest del tag in uso sia cambiato. Per la sola immagine che Docker identifica come costruita localmente, Imageria consulta, mediante l'API Docker 1.55 o successiva, le attestazioni SLSA collegate al manifest effettivamente in esecuzione: verifica che il soggetto coincida con quel manifest e ricava i riferimenti e i digest delle dipendenze immagine riconosciute. Questa provenienza è distinta dal controllo `--pull`, non ne è un prerequisito e non viene verificata la firma: può comprendere stadi o altre immagini utilizzate dalla build oltre alla base finale, e il risultato riguarda soltanto le dipendenze registrate e riconosciute. Le attestazioni possono includere informazioni sensibili: Imageria non salva né mostra gli statement completi, soltanto i riferimenti immagine riconosciuti e i digest.

Se la provenienza non è disponibile o non è collegabile al manifest in esecuzione, Docker confronta gli strati dell'immagine con quelli delle immagini locali con tag della stessa piattaforma. Mostra le corrispondenze con la sequenza iniziale più lunga come «base probabile», non come identificazione certa del FROM o prova che il tag sia attuale. Se non ci sono corrispondenze o il controllo non riesce, la provenienza resta non identificabile/non verificata; questo dato da solo non rende grigio un controllo `FROM`/`COPY --from` completato. Le immagini che Docker identifica come scaricate e quelle la cui origine effettiva non è confermata non eseguono questi controlli, anche se la configurazione Compose corrente descrive una build. L’identità può mancare nelle versioni precedenti del daemon o essere ambigua se riporta sia build sia pull. Non si presume che un'immagine con build locale debba essere pubblicata.

Per le immagini da registry, Skopeo confronta identità dello stesso tipo: digest manifest/index quando coincidono, altrimenti confronta i digest delle configurazioni delle immagini per la piattaforma selezionata. Se Docker ha rimosso i tag e i RepoDigests dell’immagine ancora in uso, Imageria può usare il manifest insieme all’origine del pull confermata dal daemon, solo se corrisponde al repository richiesto. Se la vecchia immagine usa un manifest/index, il manifest precedente deve essere ancora consultabile: altrimenti il confronto è non verificato. Il confronto non propone nuovi tag e, per riferimenti fissati a digest, controlla il digest fissato. I risultati registrati con il precedente metodo non sono considerati validi fino a un nuovo controllo. Registry privati o non raggiungibili, piattaforme ambigue, immagini non disponibili e sorgenti non accessibili restano non verificati. L'accesso ai registry è **anonimo**, anche se sono salvate credenziali GHCR per la pubblicazione.

Trivy scansiona l'immagine locale usata dal container, non quella eventualmente disponibile nel registry. Per immagini runtime non più presenti localmente può esportare il filesystem del container, escludendo i volumi montati; questa scansione non descrive più i layer originali. I risultati Trivy vengono conservati soltanto quando l'ID immutabile dell'immagine è lo stesso e non vengono attribuiti a una nuova immagine.

## Limiti operativi

Il controllo directory non interpreta `.dockerignore` ed esclude `.git`; non descrive necessariamente gli input effettivi di una build. Per le directory locali il primo controllo riuscito stabilisce un riferimento. Si può eseguire una sola operazione di controllo/build alla volta. Le prove sono in gran parte simulate: verificare su una installazione reale prima di affidarle operazioni importanti.

## Pubblicazione

Prima di distribuire screenshot o release, segui la [verifica di riservatezza](PUBLISHING.md), che copre file, cronologia Git, metadati e dettagli dell’infrastruttura.

## Licenza

Il codice di Imageria è distribuito secondo la GNU Affero General Public License, versione 3 o successiva (`AGPL-3.0-or-later`); vedi [LICENSE](LICENSE). È consentito l’uso commerciale nel rispetto dei termini della licenza. I componenti di terze parti mantengono le rispettive licenze.
