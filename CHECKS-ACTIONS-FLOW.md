# Flusso di check e action plugin

## Obiettivo

Rendere i controlli estendibili e le azioni sostituibili o aggiungibili, mantenendo un flusso centrale comprensibile. Un plugin descrive un controllo o un attuatore; il core coordina esecuzione, risultati, stato complessivo, autorizzazioni e persistenza.

La prima implementazione deve adattarsi ai moduli esistenti senza cambiare il comportamento visibile. Il caricamento di codice di terzi e l'esecuzione automatica delle action sono fasi successive.

## Concetti

### Inventario e accesso alle risorse

Il core mantiene il modello canonico di soggetti e l'inventario iniziale dei container Compose tramite Docker. L'inventario è un servizio di base condiviso, non un `CheckPlugin`: tutti i check devono ricevere la stessa descrizione normalizzata dei soggetti.

Se in futuro Imageria dovrà scoprire soggetti da runtime diversi, si potrà introdurre un'interfaccia separata `InventoryProvider` (per esempio un provider Docker o Kubernetes). Non è necessaria per la prima versione dei plugin di check.

Ogni plugin dichiara i requisiti dell'ambiente host: accesso al Docker API e ai percorsi host nominati per ruolo, con modalità `read` o `read_write`. Il core confronta tali requisiti con il Compose di deployment e lo stato effettivo dei mount; se mancano, mostra il plugin come non disponibile e indica cosa va configurato. Installare o abilitare un plugin non modifica automaticamente il Compose: l'operatore applica i mount richiesti e ricrea il container. Un mount `read_write` permette alle action di modificare, per esempio, Dockerfile o Compose.

Tutti i plugin installati condividono intenzionalmente lo stesso ambito di sicurezza del core. Un plugin che accede al Docker socket ha il controllo effettivo del daemon; il mount del socket non offre una distinzione affidabile fra API Docker in sola lettura e di scrittura. Analogamente, se un percorso è montato in scrittura, tutti i plugin nello stesso processo possono scriverci. I requisiti dichiarati rendono le necessità visibili e verificabili nel deployment, ma non isolano un plugin dagli altri.

Check e action handler usano i servizi e i client condivisi del core per mantenere coerenti logging, lock, timeouts e registrazione. Il contratto dice quali accessi un plugin si aspetta; l'implementazione resta codice fidato con i privilegi dell'applicazione. L'installazione di codice di terzi è quindi una scelta di fiducia sull'intero ambito di sicurezza Imageria, non un'autorizzazione limitata al singolo plugin.

### `CheckPlugin`

Esegue un controllo in sola lettura e produce zero o più `Finding`. Ogni plugin dichiara:

- identificatore stabile e versione del contratto;
- scope supportato: `node`, `stack`, `container`, `image` o `project`;
- tipi di `Finding` che può produrre, con schema, impatto e tipi di action compatibili;
- input consumati da altri check, dichiarati come obbligatori o facoltativi;
- eventuali vincoli di ordine senza dipendenza dai risultati;
- opzioni configurabili e relativi valori predefiniti.

Il plugin riceve dal core un contesto limitato: soggetto da controllare, risultati richiesti, servizi condivisi di cache, rate limit, log e accesso ai dati necessari. Non aggiorna direttamente il database, l'API o l'interfaccia.

L'orchestratore crea un contesto per operazione e lo condivide con i check, anche quando elabora gli stack uno alla volta. Le cache della scansione sono condivise tra gli stack della stessa operazione e si eliminano al termine; il rate limiter è un servizio condiviso dal processo e viene usato anche dagli scan successivi e da quelli di un singolo stack.

### `Finding`

È una rilevazione tipizzata e associata a un soggetto. Il modello comune contiene:

- `type`: tipo stabile e namespaced, per esempio `imageria.runtime_image_outdated`;
- `subject`: identificativo del container, stack, progetto o immagine;
- `evidence`: dati verificabili che spiegano la rilevazione;
- `impact`: uno dei valori standard `blocking`, `actionable`, `advisory`, `informational` o `unknown`;
- `action_types`: zero o più tipi di action compatibili;
- `observed_at` e versione del check che ha prodotto il dato.

Il core assegna un identificativo stabile derivato da plugin, tipo e soggetto. Messaggi e dettagli specifici restano estendibili; l'evidenza non deve contenere segreti.

Gli esiti di esecuzione del check e il ciclo di vita dei finding restano distinti:

- esecuzione del check: `complete`, `partial`, `failed`, `blocked`, `not_applicable`;
- finding: `active` o `resolved`.

Un check completo può risolvere i finding precedenti dello stesso plugin e soggetto che non ha più rilevato. Un check fallito o parziale non chiude finding precedenti: li lascia con l'ultima evidenza e li segnala come non aggiornati. Un errore non equivale a un esito positivo.

### `Action`

È un piano concreto per un soggetto e un finding, distinto dal tipo generico di action. Contiene tipo, parametri validati, target, anteprima dell'effetto e stato di esecuzione.

Stati iniziali previsti: `planned`, `approval_required`, `running`, `succeeded`, `failed`, `cancelled`, `verification_pending`. L'esito `succeeded` significa che l'handler ha terminato l'operazione; il finding si chiude solo dopo un check che conferma la risoluzione.

### `ActionHandler`

Implementa uno o più tipi di action e dichiara per ciascuno:

- identificatore namespaced e versione;
- finding e scope compatibili;
- schema dei parametri;
- modalità di anteprima e permessi richiesti;
- comportamento di esecuzione e dati di esito.

Il planner abbina `Finding.action_types` ai tipi registrati dagli handler. Se non trova un handler compatibile, il finding resta visibile senza action eseguibile.

## Flusso

```mermaid
flowchart LR
    S[Soggetti e inventario] --> O[Orchestratore]
    O --> C[CheckPlugin]
    C --> F[Finding validati]
    F --> P[Policy e planner]
    P --> A[Action proposta]
    A --> H[ActionHandler]
    H --> V[Nuovo check di verifica]
    V --> F
```

1. L'orchestratore seleziona i soggetti, l'ordine dei check e le dipendenze.
2. I `CheckPlugin` raccolgono evidenze usando le risorse condivise dal contesto.
3. Il core valida gli output, aggiorna i finding e calcola lo stato complessivo secondo una policy centrale.
4. Il planner abbina i finding ai tipi di action disponibili e prepara piani senza effetti collaterali.
5. L'utente o una policy autorizzata avvia l'action attraverso un `ActionHandler`.
6. Il core registra operazione ed esito; un nuovo check verifica e aggiorna il finding.

## Dipendenze e ordine dei check

Una dipendenza dati e un vincolo d'ordine sono concetti diversi e vanno dichiarati separatamente:

- `inputs` elenca i prodotti dati consumati, il plugin produttore, la versione dello schema e se ciascun input è `required` o `optional`;
- `runs_after` impone solo l'ordine d'esecuzione e non implica che il check consumi l'output del plugin precedente.

Il core costruisce un grafo d'esecuzione dai vincoli e lo valida prima di iniziare. Rifiuta produttori mancanti, cicli e versioni di schema incompatibili. La corrispondenza fra scope produttore e consumatore deve essere esplicita: uno stack non può ricevere implicitamente risultati di un altro stack.

Se manca un input `required`, il check consumatore risulta `blocked` e non viene invocato. Se manca un input `optional`, il plugin può usare il proprio percorso alternativo; il suo esito diventa `partial` se l'assenza limita ciò che può verificare. Un errore del produttore blocca solo i consumatori che richiedono quell'output; gli altri check indipendenti proseguono.

Per i controlli attuali, il dato di versione dell'immagine trovato da Skopeo può essere un input facoltativo del lifecycle; il lifecycle può usare anche le informazioni già presenti sull'immagine. Renovate consuma i riferimenti Compose raccolti dall'inventario, non i risultati Skopeo o lifecycle. La sequenza `registry → lifecycle → Renovate` mantiene la priorità dei controlli essenziali, ma non deve dichiarare false dipendenze dati.

## API e dashboard

La registry dei plugin e i risultati sono dati applicativi posseduti dal core, non informazioni che la dashboard ricostruisce da sola.

L'API deve rendere disponibile un catalogo generico dei `CheckPlugin` e degli `ActionHandler`, con almeno:

- identificatore, tipo (`check` o `action_handler`) e versione del contratto;
- registrato, abilitato e disponibile, distinti tra loro;
- scope supportati, tipi di finding prodotti e tipi di action offerti;
- requisiti host dichiarati e presenti/mancanti nel deployment;
- motivazione leggibile se non è disponibile, per esempio dipendenza mancante o versione incompatibile.

I risultati esposti dall'API devono essere normalizzati e collegabili al plugin che li ha prodotti. Per ogni esecuzione: plugin e versione, soggetto, stato (`complete`, `partial`, `failed`, `blocked`), tempi, riepilogo, finding associati e diagnostica sicura. Le risposte node/project includono i finding correnti con `finding_id`, `type`, `subject`, `impact`, evidenze consentite, stato e `action_types`. Le action proposte o eseguite fanno riferimento al finding, al tipo di action e all'handler; il loro stato e risultato restano consultabili anche tramite le operazioni registrate dal core.

I percorsi precisi possono evolvere insieme al contratto API v1 in modo additivo: il requisito è poter leggere sia il catalogo installato/configurato sia le esecuzioni e i finding correnti e recenti. L'API non espone codice, segreti, percorsi locali, credenziali, output grezzo del plugin o stack trace; gli schemi e i messaggi sono validati e sanificati dal core.

La dashboard consuma questi dati tramite l'API e mostra in modo generico quali plugin sono registrati, abilitati o disponibili, l'ultimo esito, i finding prodotti e gli handler compatibili. Il dettaglio di un finding mostra le evidenze e le action possibili; il dettaglio di un'action mostra anteprima, stato ed esito. I finding non riconosciuti restano consultabili senza codice di presentazione specifico. La dashboard non esegue né renderizza markup fornito dai plugin.

L'impact dichiarato dal tipo di finding usa un vocabolario limitato e viene interpretato dalla policy centrale. Un plugin non imposta direttamente il colore della dashboard né può trasformare un errore in un esito positivo. Tipi non riconosciuti o impact mancanti restano `unknown` fino a una policy esplicita.

## Esempi di mapping

| Check | Finding | Tipo di action possibile | Nota |
|---|---|---|---|
| Registry/Skopeo | `imageria.runtime_image_outdated` | `imageria.image.pull` | La pull e l'eventuale ricreazione sono operazioni distinte. |
| Controllo delle basi | `imageria.build_input_outdated` | `imageria.image.rebuild` | Il check indica che la build corrente usa basi superate. |
| Lifecycle | `imageria.release.unsupported` | Nessuna o `imageria.compose.update_reference` | Fine supporto e disponibilità di una nuova versione sono fatti distinti. |
| Renovate | `imageria.image_update_available` | `imageria.compose.update_reference` | Una proposta è informativa finché non viene applicata e verificata. |
| Trivy | `imageria.vulnerabilities_detected` | Eventuali action specifiche future | Il risultato CVE resta distinto dal bollino di freschezza. |

Gli identificatori sono esempi del contratto futuro, non nomi già implementati.

## Confini e sicurezza

- L'orchestratore, non il plugin, sceglie scope, ordine, concorrenza e dipendenze. Le dipendenze dichiarate dai plugin formano un grafo aciclico; il core rifiuta cicli e dipendenze mancanti. La prima migrazione conserva l'ordine esistente: confronto registry/build input, lifecycle, poi suggerimenti Renovate.
- Un fallimento isolato produce un esito `failed` o `partial`; non equivale a un risultato pulito e non interrompe check indipendenti. Un check dipendente non parte se mancano le evidenze richieste. L'esito incompleto non risolve finding precedenti.
- La policy del core è l'unico punto che traduce gli impact standard nello stato complessivo e nel bollino. La configurazione può attivare check e impostarne le opzioni, ma non ridefinisce implicitamente il significato di un finding.
- Nella migrazione iniziale, i risultati e i campi persistiti/API attuali restano invariati. Un adapter traduce gli output esistenti nel modello comune; le modifiche a schema o API richiedono una fase successiva con compatibilità storica esplicita.
- Core e plugin hanno versioni di contratto distinte. Gli output vengono validati; errori di schema restano errori del plugin e non invalidano i risultati già completi di check indipendenti.
- I check sono di sola lettura per impostazione predefinita.
- Le action hanno effetti collaterali espliciti, target limitato, lock, timeout e registrazione dell'operazione.
- Le action che possono interrompere servizi o cambiare configurazione richiedono un'anteprima e una conferma, salvo policy esplicita diversa.
- L'handler non può dichiarare risolto un finding: la verifica appartiene al check che lo produce.
- La prima versione usa plugin built-in fidati e un registry statico. Non carica moduli arbitrari dalla configurazione.
- I plugin non sono sandboxati: condividono i privilegi del container Imageria e i suoi mount. Codice di terzi può essere installato solo come codice fidato per l'intero ambito di sicurezza dell'applicazione.

## Percorso incrementale d'implementazione

1. Definire i tipi e le interfacce comuni, con validazione, output JSON stabile e regole di errore/compatibilità.
2. Introdurre un registry statico e adattare un check esistente senza cambiare risultati, persistenza o ordine.
3. Convertire progressivamente gli altri check; mantenere cache, rate limit e scheduling come servizi condivisi dell'orchestratore.
4. Portare l'aggregazione dello stato sui finding standardizzati, preservando la policy corrente dei colori; aggiungere l'elaborazione progressiva per stack solo mantenendo cache e rate limit condivisi nell'operazione globale.
5. Aggiungere il planner e mostrare action proposte in sola anteprima.
6. Implementare pochi `ActionHandler` built-in, con conferma, audit e verifica tramite un nuovo check.
7. Solo dopo stabilizzare e versionare il protocollo per estensioni esterne.

Ogni fase deve poter essere rilasciata senza richiedere l'attivazione della successiva. La prima fase non introduce action automatiche né cambia i controlli esistenti.
