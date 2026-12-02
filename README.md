# Імітація TLS-рукостискання

РГР з дисципліни «Безпека програмного забезпечення».

Студент: Галай Дмитро Сергійович, ІМ-31.

## Встановлення

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Базовий варіант: чат по захищеному каналу

У двох терміналах:

```bash
python -m tls_sim.chat.server
python -m tls_sim.chat.client
```

Після рукостискання рядки, введені в терміналі, надсилаються співрозмовнику.
Команда `/file <шлях>` надсилає файл, отримані файли зберігаються в `output/downloads/`.

## Тести

```bash
python -m pytest
```
