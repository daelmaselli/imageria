# Imageria

Imageria è un coordinatore self-hosted per la manutenzione delle immagini container: collega sorgenti, controlli, build e registry indipendenti. Git, Trivy e Docker/BuildKit restano gli strumenti che eseguono il lavoro; Imageria conserva lo stato, spiega perché agire e presenta i passaggi in una dashboard. Non è limitato a immagini in esecuzione o a un singolo servizio Git/registry.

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
| Inventario degli stack Compose locali, controlli per singolo stack o globali | Disponibile in sola lettura; Compose distingue le build configurate, Renovate analizza i Dockerfile locali, Skopeo e Trivy verificano le immagini |
| Basi delle immagini configurate per build locale | Provenienza SLSA legata al manifest in esecuzione, con confronto digest anonimo; ripiego su strati locali con risultato probabilistico |
| Monitoraggio automatico `FROM`, Git interno ai Dockerfile, script custom | Non implementati |
| Configurazione guidata, storico completo, notifiche, politiche automatiche | Non implementati |
| Build da repository Git locali e worker remoti | Non implementati |

Il confronto è riferito all'ultima scansione registrata e non prova che una CVE sia definitivamente risolta; può risentire dei cambiamenti nel database di Trivy. Non si può ancora approvare l'applicazione di un diff dall'interfaccia. Se si cambia sorgente o configurazione mantenendo il nome del progetto, la baseline può non essere più confrontabile e va trattata con cautela.

## Avvio

```sh
cd /root/docker/imageria
docker compose up -d --build
```

La dashboard è disponibile su `http://localhost:8098` se il nome risolve verso la macchina Docker e la porta è raggiungibile. Al primo avvio genera la password in `data/dashboard-password` (permessi 600); il nome utente è `imageria`. Per leggere la password: `cat data/dashboard-password`. L'accesso usa autenticazione HTTP Basic: senza HTTPS la password viaggia in chiaro; usa una rete fidata oppure configura un proxy HTTPS prima di esporla su reti non fidate.

Il socket Docker concede a Imageria accesso molto ampio all'host: considera attendibili gli utenti della dashboard e i Dockerfile configurati. Un Dockerfile può eseguire comandi arbitrari durante la build.

La configurazione attiva è `data/config.yaml`; `data/config.example.yaml` contiene un esempio. Lo stato è in `data/state.sqlite3`, la cache Trivy in `data/trivy-cache`. I file dei progetti locali sono sotto `data/projects`. Una configurazione modificata a mano viene riletta ai controlli successivi; nell'editor il salvataggio è rifiutato se il file è cambiato durante la modifica.

Per seguire l'attività: `docker compose logs -f imageria`. Per i test locali: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v` (richiede PyYAML).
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

Il pulsante «Controlla con Renovate» esegue Renovate 44.263.6 in un container temporaneo, con `--platform=local --dry-run=lookup`, limitandolo al manager Dockerfile. Viene inviata al container solo una copia del Dockerfile configurato; il container non riceve socket Docker, directory sorgente, token o credenziali GHCR. Per Git remoto viene prima clonata temporaneamente la versione del branch pubblico. I risultati sono mostrati in dashboard senza modificare il sorgente, creare branch, fare push o pubblicare immagini. La modalità locale di Renovate è sperimentale: la dashboard spiega gli avvisi riconosciuti e nomina le dipendenze non valutate; errori e output non riconosciuto non sono considerati assenza di aggiornamenti. La presenza di avvisi rende l'analisi parziale: nessuna proposta trovata riguarda soltanto quanto è stato effettivamente valutato. Il controllo può richiedere rete e scarica l'immagine Renovate al primo utilizzo. I risultati possono differire da un'installazione Renovate completa, perché configurazione del repository, dipendenze private e file diversi dal Dockerfile non vengono inclusi.

Per un aggiornamento di una singola istruzione `FROM` riconosciuta senza ambiguità, Imageria mostra un diff di sola lettura derivato dalla proposta Renovate; altrimenti segnala che l'anteprima non è disponibile. Il diff non è una modifica applicata né una candidata verificata. Applicazione della proposta, build e scansione automatiche delle versioni suggerite non sono ancora implementate: Trivy verifica le candidate costruite esplicitamente dall'utente.

Per monitorare una immagine pubblicata, aggiungere per esempio `image: docker.io/library/alpine:3.21`; lo scanner legge dal registry, senza bisogno del socket. Il primo download del database di Trivy può richiedere tempo. «Attenzione» indica almeno un rilevamento o un sistema operativo fuori supporto secondo Trivy; un errore è distinto da un risultato senza vulnerabilità. Il numero zero di CVE su un sistema fuori supporto non garantisce sicurezza. La dashboard mostra fino a 100 dettagli.

## Stack Compose del nodo locale

La dashboard è divisa in «Local» (stack del nodo) e «Remote» (progetti, configurazione e credenziali). La scheda selezionata rimane attiva durante la sessione. In Local i servizi sono raggruppati per stack espandibili: il bollino segnala lo stato complessivo e ogni riga mostra immagine, origine configurata, rilevamenti critici e altri rilevamenti Trivy. Aprendo il servizio si vedono la ripartizione per gravità, i controlli separati e gli strumenti che li eseguono. Il rosso indica un aggiornamento rilevato (digest del tag, base o proposta Renovate) oppure un sistema fuori supporto; l’aggiornamento non è automaticamente una correzione delle CVE. Le CVE da sole rendono il bollino al massimo giallo, anche se critiche o alte: gravità e conteggi restano visibili nel riepilogo Trivy. Il grigio indica controlli incompleti, il blu quelli in corso e il verde controlli completi senza segnalazioni. Lo stack assume il peggior stato dei servizi: rosso, giallo, blu, grigio, verde. Il conteggio è quello dei rilevamenti Trivy, non necessariamente delle CVE uniche.

Il controllo di nuovi tag nei file Compose con Renovate non è ancora implementato: per i servizi da registry viene indicato come non verificato e impedisce il verde, anche quando il digest del tag corrente è invariato. Renovate supporta questo tipo di file, ma l’integrazione attuale di Imageria è limitata al Dockerfile.

Il controllo può riguardare tutti gli stack o un solo stack; nel secondo caso i risultati degli altri restano invariati. Docker individua i container e, se disponibile, indica tramite l’identità dell’immagine se essa è stata costruita localmente o scaricata. Compose, quando i file sono accessibili, risolve la configurazione dei servizi e i percorsi dei Dockerfile. La configurazione corrente può essere cambiata dopo l'avvio del container: non dimostra da sola come sia stata costruita l'immagine in esecuzione. Il rilevamento è un'istantanea; dopo un pull o una ricreazione occorre eseguire un nuovo controllo. Non sono eseguiti pull, modifiche ai file Compose, build, push, ricreazioni o riavvii. Le immagini condivise sono scansionate una volta per controllo. Trivy può richiedere rete e tempo per aggiornare il database.

Per leggere file Compose e Dockerfile esterni al volume dati serve un accesso aggiuntivo, limitato alla directory autorizzata: `compose.stacks.example.yaml` mostra un override da copiare e adattare come `compose.stacks.yaml`. Il montaggio è in sola lettura ma rende comunque accessibili a Imageria tutti i file sotto la directory scelta, inclusi eventuali segreti. La radice configurata in `IMAGERIA_STACKS_ROOT` deve coincidere con il percorso assoluto sul nodo Docker. L'override di esempio abilita una sola radice; più radici indipendenti richiedono un'estensione futura. Senza override il container legge soltanto `/data/projects`: per gli stack esterni il Dockerfile resta inaccessibile a Renovate. L’origine dell’immagine può essere riconosciuta dai metadati Docker anche senza file Compose; se tali metadati sono assenti o ambigui resta non verificata. Inventario e Trivy rimangono disponibili. Non aggiungere l'override alla versione Git se contiene percorsi privati. File Compose multipli, inclusioni, variabili o contesti esterni possono rendere il controllo incompleto; non vengono mostrati come assenza di aggiornamenti.

Per i servizi con `build`, Renovate analizza una copia isolata del Dockerfile e propone tag più recenti, con diff quando riconosciuto; non modifica file. Questa modalità locale di Renovate è sperimentale e limitata al Dockerfile; avvisi e dipendenze non valutate rendono il risultato parziale. Un tag più recente non significa necessariamente che il digest del tag in uso sia cambiato. Per la sola immagine che Docker identifica come costruita localmente, Imageria consulta, mediante l'API Docker 1.55 o successiva, le attestazioni SLSA collegate al manifest effettivamente in esecuzione: verifica che il soggetto coincida con quel manifest e ricava i riferimenti e i digest delle dipendenze immagine riconosciute. Consulta i tag con Skopeo e confronta i digest per la rispettiva piattaforma, usando il manifest storico se necessario. La dashboard indica separatamente digest invariato, aggiornamento e confronto non verificabile. Un riferimento fissato a digest viene confrontato soltanto con quel digest, non con una versione più recente. La provenienza è registrata dal builder, ma non ne viene verificata la firma: può comprendere stadi o altre immagini utilizzate dalla build oltre alla base finale, e il risultato riguarda soltanto le dipendenze registrate e riconosciute. Le attestazioni possono includere informazioni sensibili: Imageria non salva né mostra gli statement completi, soltanto i riferimenti immagine riconosciuti e i digest.

Se la provenienza non è disponibile o non è collegabile al manifest in esecuzione, Docker confronta gli strati della immagine con quelli delle immagini locali con tag della stessa piattaforma. Mostra le corrispondenze con la sequenza iniziale più lunga come «base probabile», non come identificazione certa del FROM o prova che il tag sia attuale. Se non ci sono corrispondenze o il controllo non riesce, il risultato è non identificabile/non verificato. Il servizio non diventa verde per un risultato probabile o incompleto. Le immagini che Docker identifica come scaricate e quelle la cui origine effettiva non è confermata non eseguono questi controlli, anche se la configurazione Compose corrente descrive una build. L’identità può mancare nelle versioni precedenti del daemon o essere ambigua se riporta sia build sia pull. Non si presume che un'immagine con build locale debba essere pubblicata.

Per le immagini da registry, Skopeo confronta identità dello stesso tipo: digest manifest/index quando coincidono, altrimenti confronta i digest delle configurazioni delle immagini per la piattaforma selezionata. Se la vecchia immagine usa un manifest/index, il manifest precedente deve essere ancora consultabile: altrimenti il confronto è non verificato. Il confronto non propone nuovi tag e, per riferimenti fissati a digest, controlla il digest fissato. I risultati registrati con il precedente metodo non sono considerati validi fino a un nuovo controllo. Registry privati o non raggiungibili, piattaforme ambigue, immagini non disponibili e sorgenti non accessibili restano non verificati. L'accesso ai registry è **anonimo**, anche se sono salvate credenziali GHCR per la pubblicazione.

Trivy scansiona l'immagine locale usata dal container, non quella eventualmente disponibile nel registry. I risultati precedenti della stessa immagine sono conservati durante una nuova verifica o un errore, senza attribuirli a una nuova immagine. Non ci sono ancora notifiche, gestione di nodi remoti o azioni di aggiornamento dei servizi.

## Limiti operativi

Il controllo directory non interpreta `.dockerignore` ed esclude `.git`; non descrive necessariamente gli input effettivi di una build. Per le directory locali il primo controllo riuscito stabilisce un riferimento. Si può eseguire una sola operazione di controllo/build alla volta. Le prove sono in gran parte simulate: verificare su una installazione reale prima di affidarle operazioni importanti.
