# Herkunft der Beispiele und Exporte

## Öffentliche Beispiele

- [Offline-Demo](../demo.py) und [Zugriffstests](../tests/test_access.py) verwenden direkt im Quellcode festgelegte Testkonten, die Adresse `demo@example.invalid` und die IP `192.0.2.7`. Die Rollen und die Begründung sind für diesen Test erfunden. Die Demo liest keine Datensätze oder alten Protokolle ein.
- [Maskierungstests](../tests/test_redaction.py) verwenden künstliche Zeichenfolgen. Die Nummern aus Nullen in beiden Testmodulen prüfen Erkennung, Trennzeichen und Platzhalter. Sie dienen keiner Prüfung gültiger Konto- oder Kartennummern.
- [Notebook 01](../notebooks/01_redaction_pii_script.ipynb) und [Notebook 04](../notebooks/04_gold_selective_demasking_with_audit_log.ipynb) enthalten eigens formulierte Dokumente für die Maskierung und die Rollenprüfung. Die Konten entstehen in `create_test_users()`. Die Adresse im Audit-Beispiel steht als Konstante im Code. Die Session-IDs werden für den Versuch erzeugt.
- [Notebook 02](../notebooks/02_bronze_recognition_masking.ipynb) vergleicht Erkennungsverfahren anhand fest hinterlegter Texte. [Notebook 03](../notebooks/03_silver_analyse_fp_fn_with_examples.ipynb) kombiniert eigene Grenzfälle optional mit den ersten 50 Trainingsbeispielen des deutschen WikiANN-Datensatzes. Diese externen Beispiele können reale Namen enthalten. Geladene Daten und gespeicherte Ausgaben gehören nicht ins Repo.

## Einordnung der früher versionierten Dateien

Der Abgleich bezieht sich auf den Stand `936cc8b`. Die Dateien lagen unter `exports/`. Die folgende Übersicht beschreibt die belegbaren Zusammenhänge, ohne die Originalwerte zu wiederholen.

| Datei | Ergebnis des Abgleichs |
|---|---|
| `redaction_result.json` | Der komplette Originaltext stimmte mit `example_text` aus Notebook 01 überein. Das frühere Exportformat enthielt zusätzlich die zehn erkannten Treffer im Klartext. |
| `audit_log.jsonl` | Alle 219 Einträge passten zu den fünf Testkonten aus `create_test_users()`. Alle elf verschiedenen nichtleeren Original-Hashes ließen sich Textstellen im Beispieldokument von Notebook 04 zuordnen. Die 87 Einträge mit gesetzter IP verwendeten den im Notebook vorgegebenen Wert. |
| `audit_log_export.json` | Alle 29 Einträge waren auch im fortlaufenden JSONL-Protokoll enthalten. Notebook 04 exportiert die Einträge des aktuellen Logger-Objekts, während die JSONL-Datei über mehrere Läufe anwächst. |
| `compliance_report.json` | Im angegebenen Zeitfenster enthält das JSONL-Protokoll genau 101 Anfragen von vier Konten, davon 56 erfolgreich und 45 abgelehnt. Die Zahlen stimmen mit dem Bericht überein. Die genaue Erzeugungsroutine des Berichts ist im damaligen Notebook nicht belegt. |

Der Abgleich spricht für Seminarversuche. Er kann die Herkunft jedes einzelnen Freitexts nicht beweisen. Die vier Dateien sind aus dem aktuellen Projektstand entfernt. Frühere Commits bleiben unverändert und können die alten Inhalte enthalten.

## Neue Beispiele hinzufügen

Ein öffentliches Beispiel sollte seine Eingabe direkt aus nachvollziehbar erfundenen Werten aufbauen. Beschreibe hier, wie die Werte entstehen und welches Verhalten sie prüfen. Verwende keine kopierten Kundenanfragen oder echten Audit-Protokolle. Lokale Exporte und Notebook-Ausgaben bleiben außerhalb der Versionsverwaltung.
