# Progetto delle notifiche

## Obiettivo e confini

Le notifiche avvisano l'operatore di cambiamenti verificati e dell'esito delle operazioni. Non sostituiscono la dashboard, non eseguono azioni e non cambiano l'esito dei controlli.

Ogni nodo Imageria è autonomo: controlla il proprio host, conserva i propri dati e invia le proprie notifiche. In un'installazione singola il nodo fa entrambe le cose. Una futura dashboard multi-nodo resta un client che interroga le API di più nodi; non è un coordinatore necessario per l'invio. Il browser non invia notifiche perché la pagina può essere chiusa e il client non è sempre attivo.

Le notifiche e gli attuatori sono interfacce distinte. Un provider comunica un evento all'esterno; un `ActionHandler` esegue un'operazione sul nodo. La consegna di una notifica non autorizza mai una pull, un rebuild, una ricreazione Compose o una modifica alla configurazione.

## Stato dell'implementazione

È disponibile un primo flusso per Runtime: il nodo rileva azioni dopo un inventario completato, controlla periodicamente lo spazio Docker dichiarato recuperabile, aggrega i cambiamenti, invia report email tramite SMTP, registra consegne e retry, supporta acknowledge e promemoria. La finestra di raccolta si sospende durante un inventario Runtime in corso. Operazioni `failed` e `interrupted` delle ultime 24 ore entrano nella sezione delle novità. La dashboard mostra lo stato e i report; la configurazione SMTP è in YAML e la credenziale facoltativa nel file privato `data/secrets/notification-email.json`.

Il report Runtime è basato sui dati attuali del nodo e non sul modello futuro `Finding`; i finding di Projects e i risultati CVE non sono ancora sorgenti di notifica. Il provider email si collega direttamente a SMTP: non usa automaticamente il comando sSMTP dell'host. La consegna è almeno una volta e può generare duplicati se il server accetta una mail ma la connessione cade prima della conferma.

Il controllo Docker df usa i valori `Reclaimable` restituiti dal daemon e apre rilievi `review_disk` quando la somma supera la soglia `notifications.docker_df.minimum_reclaimable_bytes` (1 GiB per impostazione iniziale, `0` per qualsiasi valore positivo). Le categorie interessate sono riportate come azioni «da esaminare»; Imageria non presume che la pulizia sia sicura e non esegue prune. Il dato non rappresenta lo spazio libero del filesystem. Campioni incompleti o falliti non risolvono rilievi precedenti.

## Eventi

Il core produce eventi applicativi stabili, indipendenti dal formato del messaggio del provider. Ogni evento ha un identificativo, il nodo d'origine, il tipo, il soggetto (se presente), l'istante, un riepilogo leggibile e un riferimento alla prova o all'operazione. I payload non contengono segreti, credenziali, percorsi locali o log grezzi.

Eventi iniziali proposti:

| Evento | Quando si genera | Nota |
| --- | --- | --- |
| Rilievo aperto o riattivato | Un controllo completo conferma una condizione prima assente o risolta | Invio solo al cambiamento di stato, non a ogni controllo |
| Rilievo modificato | Cambiano impatto o evidenze rilevanti secondo una regola esplicita | Evitare notifiche per timestamp o dettagli volatili |
| Rilievo risolto | Un controllo completo conferma che la condizione non sussiste più | Una scansione fallita o parziale non risolve rilievi |
| Operazione fallita o interrotta | Un'operazione registrata termina in `failed` o viene marcata `interrupted` | `finished` da solo non prova che i sottocontrolli siano riusciti |
| Operazione conclusa con problemi | Il worker termina, ma i risultati associati contengono controlli falliti o incompleti | Distinto dalla conclusione pulita e dalla consegna della notifica |

La prima versione non invia una notifica per ogni operazione riuscita. L'operatore può abilitare eventi di completamento espliciti in seguito, per tipo di operazione, se utili al proprio flusso.

## Raggruppamento e finestra di raccolta

Per impostazione predefinita, più eventi dello stesso nodo vengono raccolti in un unico report. La finestra parte dal primo evento; gli eventi successivi si aggiungono al report senza spostare indefinitamente la scadenza. Una durata iniziale di cinque minuti è una proposta da verificare nell'uso reale, configurabile per nodo. Un limite massimo alla finestra assicura che un flusso continuo di eventi produca comunque un invio.

Il report ha come punto di vista l'intervento richiesto. In apertura presenta lo stato corrente del nodo e le sezioni ordinate per prossima azione, per esempio:

- **Pull da eseguire**: stack/servizi e immagine configurata per cui il registry conferma un digest più recente.
- **Servizi da ricreare**: servizi per cui la versione desiderata è già locale ma il container usa ancora l'immagine precedente. La pull non viene ripetuta come azione richiesta.
- **Immagini locali da ricostruire con `--pull`**: build per cui è cambiato un input immagine verificato.
- **Immagini EOL/EOS da sostituire o valutare**: release fuori supporto, con EOS esplicito evidenziato separatamente secondo le regole lifecycle correnti.
- **Verifiche da ripetere o completare**: controlli falliti, parziali o non verificati, con la causa leggibile; non vengono presentati come aggiornamenti confermati.
- **Da esaminare**: rilievi informativi, CVE o altri risultati per cui Imageria non può indicare con certezza un intervento automatico.

Ogni voce indica stack/servizio, immagine o progetto coinvolto, motivo verificato, impatto e provenienza del dato. Il report non confonde pull e ricreazione, né trasforma EOL/EOS o CVE in una proposta di aggiornamento arbitraria. Se un'azione non è ancora supportata da un attuatore, mostra comunque il passo manuale consigliato e dichiara che l'esecuzione non è disponibile. Le azioni eseguibili e le proposte restano distinte.

In coda al riepilogo operativo, il report riassume le transizioni avvenute nella finestra: nuovi rilievi, modifiche e risoluzioni. Se una condizione si apre e si risolve prima dell'invio, non appare fra i problemi correnti ma resta nel riepilogo delle transizioni. Eventi ripetuti per lo stesso finding vengono accorpati e il report usa la sua evidenza più recente; non genera una riga per ogni controllo o aggiornamento.

Ogni invio è autosufficiente: deve bastare leggere il report più recente per conoscere la situazione, anche se i messaggi precedenti non sono stati letti. Perciò ogni report contiene l'intero stato corrente e tutte le azioni ancora pendenti, ordinate per intervento; non invia mai soltanto un delta. La sezione «novità» aggiunge contesto sulle transizioni recenti, ma non è necessaria per ricostruire lo stato. Una risoluzione compare tra le novità e scompare dalle azioni ancora pendenti. Le condizioni già acknowledge possono essere mostrate nel report complessivo come «prese in carico», ma non generano da sole nuovi avvisi o promemoria. Il report riporta l'ora dello snapshot e una sequenza crescente per rendere riconoscibili eventuali consegne fuori ordine.

Al momento dell'invio il nodo crea e persiste uno snapshot del report. Così un retry invia lo stesso contenuto anche se nel frattempo lo stato cambia; un report successivo descriverà lo stato aggiornato. L'invio è serializzato per destinazione e i report non ancora partiti possono essere accorpati al più recente, così un arretrato non produce una raffica di snapshot ormai superati. Se un esito di consegna è ambiguo, un messaggio più vecchio potrebbe comunque arrivare dopo: la sequenza crescente e l'ora dello snapshot identificano quale report descrive lo stato più recente. Al riavvio, le finestre pendenti vengono riprese. Le API mostrano sia il periodo coperto sia l'istante dello snapshot.

Eventi ad alta urgenza possono avere una policy di invio immediato, disattivata finché le categorie non sono definite. Anche gli invii immediati dovrebbero avere un breve raggruppamento per nodo, per accorpare condizioni emerse nello stesso controllo. La policy deve rendere chiaro quali eventi saltano la finestra ordinaria.

## Acknowledge e promemoria

L'acknowledge prende in carico un singolo finding attivo, senza risolverlo e senza eseguire un'azione. Registra quando e da quale client/identità è stato fatto; un commento è facoltativo. Si applica alla versione significativa dello stato, identificata da un fingerprint che include soggetto, impatto, condizione ed eventuale azione consigliata, ma esclude timestamp e dettagli volatili.

Finché quello stato resta invariato, l'acknowledge silenzia gli avvisi e i promemoria specifici per il finding. Se la condizione cambia in modo sostanziale (per esempio aumenta l'impatto, cambia l'intervento richiesto o cambia il soggetto), l'acknowledge precedente non vale più e la novità viene segnalata. Se il finding si risolve, l'acknowledge si chiude con esso; una successiva riapertura richiede una nuova presa in carico. Controlli falliti o parziali non cambiano il fingerprint e non rimuovono l'acknowledge.

I finding non acknowledge e ancora attivi possono generare un promemoria aggregato. Una cadenza iniziale di 24 ore dall'ultimo report è la proposta predefinita, configurabile per nodo e disattivabile; ogni promemoria raccoglie tutti gli elementi ancora pendenti in un unico report. Il timer si applica al report del nodo, non a ogni singolo finding. Nuove condizioni o cambiamenti significativi entrano nella sezione novità e ripartono dalla normale finestra di raccolta, mentre il promemoria successivo resta consolidato. L'acknowledge di un elemento non azzera né nasconde gli altri.

L'API espone lettura dello stato di acknowledge e un'operazione esplicita per acknowledge/unacknowledge, con controllo di revisione o fingerprint per evitare di prendere in carico una condizione che nel frattempo è cambiata. Nella dashboard i rilievi associati a un servizio non verde si prendono in carico nel dettaglio di quel servizio; la riga mostra un badge con quanti rilievi sono presi in carico, anche quando il dettaglio è chiuso. Le condizioni globali del nodo restano nel pannello notifiche. I client di terze parti usano lo stesso contratto. L'acknowledge è distinto dal retry di una consegna e dalla risoluzione verificata dal check.

Oggi Imageria non ha ancora un archivio canonico del ciclo di vita dei finding. La prima implementazione deve derivare eventi solo da risultati già persistiti e sufficienti a dimostrare la transizione, mantenendo i limiti specifici dei controlli attuali. La futura migrazione al modello `Finding` descritto in [CHECKS-ACTIONS-FLOW.md](CHECKS-ACTIONS-FLOW.md) dovrà conservare gli identificativi e lo storico degli eventi. Un esito incompleto non può essere trasformato in un rilievo risolto.

## Configurazione e destinatari

La configurazione delle regole appartiene al nodo e può selezionare categorie, impatto minimo, stack/progetto e tipi di operazione. I valori iniziali sono conservativi: rilievi nuovi o riattivati e operazioni fallite/interrotte; risoluzioni e modifiche sono configurabili. Il raggruppamento per nodo è la modalità iniziale; la durata della finestra e la cadenza dei promemoria aggregati sono configurabili. Digest a orari fissi, indipendenti dalla presenza di criticità pendenti, restano rinviati.

La configurazione funzionale resta YAML, editabile anche a mano e tramite dashboard. I segreti dei provider non entrano nel YAML né nelle variabili d'ambiente del container. Si riusa `data/secrets/`, già usata per GHCR: file di credenziale con permessi `600` in una directory `700`, gestiti tramite API che non restituiscono il valore. L'archivio non è cifrato: proteggere il volume e i backup. Le credenziali email/provider restano distinte da quelle del registry. Per SMTP, server, porta, mittente, destinatario e modalità TLS sono configurazione non segreta; username e password sono una credenziale facoltativa, così un relay che non richiede autenticazione può essere usato senza inserirne.

Le policy sono valutate dal nodo che possiede il risultato. Una dashboard multi-nodo potrà mostrare e modificare le impostazioni di ciascun nodo tramite le rispettive API, con conferma per il salvataggio su ciascun nodo. Non esiste una policy globale implicita e la dashboard non custodisce le credenziali dei provider.

## Provider e primo canale

Il core definisce un'interfaccia piccola per i provider: identificatore stabile, schema della configurazione non segreta, validazione, verifica della connessione e invio di un report strutturato con classificazione dell'esito (consegnato, temporaneo, permanente). Il provider traduce il report nel formato del proprio canale; non legge direttamente il database e non decide quali eventi includere, quando inviare o come fare retry.

La prima implementazione usa moduli Python versionati insieme a Imageria, raccolti in `core/notifications/providers/` e registrati esplicitamente dal core. Per esempio, un modulo per ntfy e uno per webhook possono implementare lo stesso contratto senza duplicare outbox, policy, batching o acknowledge. La configurazione seleziona l'identificatore del provider registrato. Aggiungere un file alla directory non deve attivare codice al volo e non richiede una directory di script montata sul nodo.

Non propongo script shell caricati da una cartella dati: devono ricevere credenziali, possono eseguire comandi con gli stessi privilegi del processo Imageria e hanno contratti fragili per timeout, output, retry e diagnostica. In futuro si può valutare un protocollo per provider esterni, con manifest e scambio JSON, ma un processo separato non è automaticamente isolato: installazione, privilegi, accesso ai segreti e destinazioni di rete richiedono un modello di fiducia esplicito. La prima versione usa provider built-in fidati.

Per il primo prototipo è adatto un webhook configurabile, perché consente di integrare servizi diversi senza legare il core a un singolo vendor. Richiede validazione stretta di URL e protocollo, verifica TLS, protezione contro destinazioni localhost/link-local/private non autorizzate, limiti di redirect e timeout, e redazione di token e URL sensibili nei log. La possibilità di usare endpoint interni deve essere un'opzione esplicita. Prima di implementare questo canale, va confermato che il webhook sia il canale desiderato; l'interfaccia del provider resta utilizzabile anche con email o servizi specifici.

Il registry dei provider iniziale è statico e composto da integrazioni fidate, in linea con il modello dei plugin built-in per check e action. Caricare codice arbitrario di terzi non fa parte di questo lavoro.

## Coda e consegna

Eventi, finestre di raccolta, snapshot dei report e tentativi di consegna sono persistiti nel database locale in una coda outbox. La creazione dell'evento è transazionale con l'aggiornamento dello stato che lo ha generato. Un worker locale elabora le finestre e la coda senza tenere occupato il worker dei controlli. Riavvio e indisponibilità del provider non devono perdere eventi o report già registrati.

La garanzia realistica è consegna *at least once*: dopo un timeout non sempre è possibile sapere se il destinatario abbia ricevuto il messaggio. Ogni consegna usa un ID evento stabile e, se il provider lo supporta, una chiave di idempotenza. Un duplicato raro è possibile e va riconosciuto come tale nell'interfaccia. Non si promette consegna exactly-once.

Gli errori temporanei sono ritentati con backoff esponenziale e jitter, con limite e stato consultabile; gli errori permanenti restano visibili senza retry automatico continuo. La consegna fallita non modifica lo stato del finding né dell'operazione. Gli eventi non vengono cancellati silenziosamente quando la coda è piena: il sistema applica limiti documentati, segnala la condizione e conserva l'esito del tentativo.

Stati minimi di consegna: `pending`, `sending`, `delivered`, `retrying`, `failed`, `cancelled`. La cronologia mostra evento, destinatario/provider, tentativi, timestamp e diagnostica sanificata. La retention è configurabile o limitata per numero/età; il limite non deve eliminare eventi pendenti.

## API e dashboard

Le API v1 si estendono solo in modo additivo. La prima implementazione espone almeno:

- lettura e aggiornamento della configurazione non segreta e della revisione;
- gestione separata delle credenziali del provider, senza restituire il segreto;
- verifica di configurazione e credenziali senza inviare eventi reali;
- lettura paginata di eventi e stato delle consegne;
- lettura e aggiornamento dello stato di acknowledge per i finding;
- retry esplicito di una consegna fallita, con protezione contro invii concorrenti.

Le API distinguono il test di connessione dall'invio esplicito di una notifica di prova, indicando il destinatario. La dashboard predefinita non espone questi controlli SMTP e non mostra payload grezzi del provider, segreti o dettagli interni.

La dashboard, come gli altri client, usa le API. Mostra lo stato delle notifiche e le consegne fallite e consente di ritentare una consegna. La dashboard predefinita non gestisce i parametri SMTP o i segreti; le impostazioni non segrete sono nel YAML e le credenziali facoltative nel file sotto `data/secrets/`. L'errore del provider è presentato accanto alla notifica, non come errore del controllo che l'ha generata.

## Fasi suggerite

1. **Completata per Runtime:** definire le azioni correnti, gli eventi di transizione e i fingerprint; un controllo fallito non risolve rilievi precedenti.
2. **Completata per Runtime:** persistere acknowledge, finestre, snapshot dei report, outbox e retry con worker separato.
3. **Completata per email SMTP:** supportare TLS, autenticazione facoltativa, test di connessione e test di invio; credenziali protette in `data/secrets/`.
4. **Completata per il primo provider:** esporre API documentate e configurazione, stato, acknowledge e consegne nella dashboard del nodo.
5. Integrazione della vista multi-nodo quando il relativo client sarà progettato: ogni richiesta continua a essere eseguita sul nodo proprietario.
6. Collegare le notifiche ai finding normalizzati e agli ActionHandler quando quei contratti saranno implementati; nessuna action parte da una notifica.

Ogni fase deve poter essere rilasciata separatamente. La prima versione resta manuale e locale al nodo; digest a orari fissi indipendenti dalle criticità, schedulazioni avanzate, plugin esterni e automazioni sono decisioni successive.

## Decisioni per le estensioni future

- Canali aggiuntivi e relativo contratto di provider built-in.
- Sorgenti e policy per Projects, CVE e finding normalizzati.
- Categorie che possono saltare la normale finestra di raccolta.
- Retention configurabile per eventi e report consegnati.
- Integrazione facoltativa con un relay di sistema come sSMTP, senza montare segreti host nel container.
