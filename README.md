# PII Detection & Masking in LLMs

Dieses Seminarprojekt untersucht, welche personenbezogenen Daten ein Filter vor einem LLM-Aufruf erkennt, welche er übersieht und wer einzelne Werte wieder sehen darf. Vier Notebooks vergleichen reguläre Ausdrücke mit Named Entity Recognition (NER). Das Python-Modul lässt sich auch ohne Modell ausprobieren.

## In einer Minute ausprobieren

Im Projektordner reichen Python 3.12 und die Standardbibliothek. Die [Demo](demo.py) benötigt weder API-Schlüssel noch Netzwerkzugriff und schreibt keine Protokolldatei.

```bash
python demo.py
```

Die Demo maskiert die erfundene Eingabe `Kontakt demo@example.invalid, IP 192.0.2.7`. Anschließend fragt jede Rolle beide Werte mit derselben Begründung an.

| Rolle | Sichtbarer Text | Zugriffsentscheidungen |
|---|---|---|
| `PUBLIC` | `Kontakt [EMAIL_1], IP [IP_ADDRESS_1]` | Beide Anfragen abgelehnt |
| `INTERNAL` | `Kontakt demo@example.invalid, IP [IP_ADDRESS_1]` | E-Mail freigegeben, IP abgelehnt |

Für die IP-Adresse verlangt die [Rollentabelle](src/audit_logger.py) mindestens `CONFIDENTIAL`. Das Modul prüft die vom Aufrufer gesetzte Rolle. Eine echte Anmeldung oder Identitätsprüfung ist nicht Teil des Projekts.

## Maskierung und Freigabe im Code

```python
from src.audit_logger import AccessLevel, AuditLogger, User
from src.pii_redactor import PIIRedactor

result = PIIRedactor().redact("Kontakt demo@example.invalid", method="regex")
logger = AuditLogger(require_reason=True)
for match in result.matches:
    logger.register_pii(match.placeholder, match.text, match.pii_type.value)

guest = User("demo", "Testkonto", AccessLevel.PUBLIC)
value, entry = logger.demask("[EMAIL_1]", guest, reason="Rollentest")
assert value is None
assert entry.action == "DEMASK_DENIED"
```

Ein Platzhalter wie `[EMAIL_1]` gilt innerhalb eines Dokuments. Verwende pro Dokument einen eigenen Logger. Die Originale liegen während der Verarbeitung im Arbeitsspeicher. Ein Hash im `mapping` reicht zur Demaskierung nicht aus.

**Was ein Export enthält**

`result.to_json()` und `result.to_dict()` liefern den maskierten Text und die Metadaten der Treffer. Wer das frühere vollständige Format lokal benötigt, kann `include_sensitive=True` angeben. Dann enthält der Export auch Originaltext, Treffertexte, Hashwerte und Zuordnungen. Die Audit-Dateien können unter anderem Benutzernamen, IP-Adressen und Freitextbegründungen enthalten. Halte diese Dateien lokal.

**Grenzen der Erkennung**

Ein übersehener Name bleibt auch im maskierten Text lesbar. Umgekehrt kann eine fünfstellige Zahl als Telefonnummer eingestuft werden. Prüfe den Text vor der Weitergabe. Die Demo arbeitet ausschließlich mit erfundenen Werten. [Datenherkunft und Hinweise zu den bisherigen Exporten](docs/datenherkunft.md)

## Tests und Prüfung vor dem Commit

```bash
python -m unittest discover -s tests -v
python tools/check_public_files.py
```

Die [GitHub Action](https://github.com/werzingerma/llm-pii-detection/actions/workflows/offline.yml) führt beide Prüfungen und die Demo aus. In einem Git-Checkout meldet der zweite Befehl versionierte Dateien, die unter die Regeln der `.gitignore` fallen, sowie gespeicherte Notebook-Ausgaben, Anhänge und Widget-Daten. Er prüft keine beliebigen Texte auf personenbezogene Inhalte. Prüfe neue Beispiele vor dem Commit selbst und dokumentiere ihre Herkunft.

## Notebooks

| Notebook | Fragestellung |
|---|---|
| [01 · Maskierung und RAG](notebooks/01_redaction_pii_script.ipynb) | Wie verändert sich die Antwort, wenn der Kontext vor dem Modellaufruf maskiert wird? |
| [02 · Regex und NER](notebooks/02_bronze_recognition_masking.ipynb) | Welche Treffer liefern Regeln, Sprachmodell und Kombination? |
| [03 · Fehleranalyse](notebooks/03_silver_analyse_fp_fn_with_examples.ipynb) | Welche Beispiele erzeugen Fehlalarme oder bleiben unerkannt? |
| [04 · Selektive Demaskierung](notebooks/04_gold_selective_demasking_with_audit_log.ipynb) | Wie wirken sich Rolle und Begründung auf die Freigabe aus? |

Für die Notebooks brauchst du zusätzliche Pakete. Erstelle eine virtuelle Umgebung mit `python -m venv .venv` und aktiviere sie in PowerShell mit `.\.venv\Scripts\Activate.ps1` oder unter Linux und macOS mit `source .venv/bin/activate`.

```bash
python -m pip install -r requirements.txt
python -m spacy download de_core_news_lg
jupyter notebook
```

Die Notebooks können externe Modelle und Datensätze herunterladen. Für die lokalen LLM-Vergleiche den Pfad zum eigenen GGUF-Modell in der jeweiligen Zelle anpassen. Ergebnisse entstehen in `exports/`. Entferne vor einem Commit alle Zellenausgaben und speichere das Notebook erneut.

## Seminarunterlagen

[Seminararbeit](docs/Seminararbeit_Personenbezogene_Daten_in_Large_Language_Models.pdf) · [Präsentation](docs/LLM_PII_Presentation.pdf)
