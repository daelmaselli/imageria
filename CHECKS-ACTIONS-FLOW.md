# Flusso di check e action plugin

## Obiettivo

Rendere i controlli estendibili e le azioni sostituibili o aggiungibili, mantenendo un flusso centrale comprensibile. Un plugin descrive un controllo o un attuatore; il core coordina esecuzione, risultati, stato complessivo, autorizzazioni e persistenza.

La prima implementazione deve adattarsi ai moduli esistenti senza cambiare il comportamento visibile. Il caricamento di codice di terzi e l'esecuzione automatica delle action sono fasi successive.

## Concetti

### `CheckPlugin`

Esegue un controllo in sola lettura e produce zero o più `Finding`. Ogni plugin dichiara:

- identificatore stabile e versione del contratto;
- scope supportato: `node`, `stack`, `container`, `image` o `project`;
- tipi di `Finding` che può produrre, con schema, impatto e tipi di action compatibili;
- eventuali dipendenze da risultati prodotti da altri check;
- opzioni configurabili e relativi valori predefiniti.

Il plugin riceve dal core un contesto limitato: soggetto da controllare, risultati richiesti, servizi condivisi di cache, rate limit, log e accesso ai dati necessari. Non aggiorna direttamente il database, l'API o l'interfaccia.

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

- esecuzione del check: `complete`, `partial`, `failed`, `not_applicable`;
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

- I check sono di sola lettura per impostazione predefinita.
- Le action hanno effetti collaterali espliciti, target limitato, lock, timeout e registrazione dell'operazione.
- Le action che possono interrompere servizi o cambiare configurazione richiedono un'anteprima e una conferma, salvo policy esplicita diversa.
- L'handler non può dichiarare risolto un finding: la verifica appartiene al check che lo produce.
- La prima versione usa plugin built-in fidati e un registry statico. Non carica moduli arbitrari dalla configurazione.
- Un'estensione di terzi in-process avrebbe i privilegi dell'applicazione, compreso l'accesso al socket Docker. Un protocollo esterno JSON, versionato e isolato, va progettato prima di supportare codice non fidato.

## Percorso incrementale d'implementazione

1. Definire i tipi e le interfacce comuni, con validazione e output JSON stabile.
2. Introdurre un registry statico e adattare un check esistente senza cambiare risultati o ordine.
3. Convertire progressivamente gli altri check; mantenere cache, rate limit e scheduling come servizi condivisi dell'orchestratore.
4. Portare l'aggregazione dello stato sui finding standardizzati, preservando la policy corrente dei colori.
5. Aggiungere il planner e mostrare action proposte in sola anteprima.
6. Implementare pochi `ActionHandler` built-in, con conferma, audit e verifica tramite un nuovo check.
7. Solo dopo stabilizzare e versionare il protocollo per estensioni esterne.

Ogni fase deve poter essere rilasciata senza richiedere l'attivazione della successiva. La prima fase non introduce action automatiche né cambia i controlli esistenti.
