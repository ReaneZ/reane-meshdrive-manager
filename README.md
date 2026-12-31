# REANE MeshDrive Manager `v3.1.0`

[![REANE Trust](https://img.shields.io/badge/REANE_Trust-Authenticode_Verified-10b981?style=for-the-badge)](https://trust.reane.com.ua/releases.html?app=meshdrive-manager)
[![ClamAV](https://img.shields.io/badge/ClamAV_Enterprise-CLEAN-34d399?style=for-the-badge)](https://trust.reane.com.ua/releases.html?app=meshdrive-manager)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F62-brightgreen?style=for-the-badge)](https://www.virustotal.com/gui/file/992c04c48efe3433861dce59d631b0e490f9bb88e5e8aa3eb5fb31d044e10975)
[![License: MIT](https://img.shields.io/badge/License-MIT-38bdf8?style=for-the-badge)](./LICENSE)

REANE MeshDrive Manager v3.1.0 — Zero-Plaintext графический мастер сетевых дисков REANE MeshNet (SMB3 / NetBird) для Windows 10/11. Поддерживает светлую и тёмную тему WPF, выбор буквы диска (D:–Z:), встроенную проверку обновлений через REANE Trust, 8-шаговый мастер диагностики и авто-подготовку Windows (Root CA, EnableLinkedConnections, правила Firewall для MeshNet и авто-переподключение).

---

## ⬇️ Скачать готовый комплект (Работает на любом ПК)

| Канал загрузки | Ссылка | Назначение |
|---|---|---|
| **REANE Trust CDN (Основной)** | [⬇️ REANE-MeshDrive-Manager-v3.1.0-Windows.zip](https://trust.reane.com.ua/api/verification/ecosystem/software/download/VRF-SW-MD2026?format=zip) | Официальный портал с живым отчётом подписи и AV |
| **GitHub Releases (Резервное зеркало)** | [🐙 Releases v3.1.0](https://github.com/ReaneZ/reane-meshdrive-manager/releases/tag/v3.1.0) | Резервный канал загрузки подписанного ZIP и `SHA256SUMS.txt` |
| **Страница релиза и аудита** | [🛡️ trust.reane.com.ua/releases.html?app=meshdrive-manager](https://trust.reane.com.ua/releases.html?app=meshdrive-manager) | Полный паспорт, сертификат Authenticode, ClamAV & VirusTotal |

> **Почему комплект `.ZIP` запускается на любом Windows 10/11 без ошибок?**
> Внутри архива лежат подписанные файлы и умный `.cmd`-лаунчер, который автоматически снимает метку интернета Windows (`Unblock-File`) и запускает PowerShell с `-ExecutionPolicy Bypass` — без ручных настроек системы.

---

## ✨ Возможности

- Встроенная проверка цифровой подписи, авто-предложение установки REANE Root CA и блокировка при модификации файла (SHA-256 Anti-Tamper)
- Современный графический интерфейс Windows WPF со светлой и тёмной темой
- Zero-Plaintext хранение учётных данных через защищённое хранилище Windows Credential Manager
- Выбор буквы диска (D:–Z:) и автоматическое переподключение при входе в систему
- 8-шаговый мастер самодиагностики SMB3 / NetBird / Firewall / DNS
- Встроенный Run-MeshDrive-Manager.cmd запускает WPF GUI в 1 клик на любом Windows 10/11

## 🚀 Быстрый запуск

**Системные требования:** Windows 10 / 11, установленный клиент NetBird / REANE MeshNet и доступ к сетевому хранилищу MeshDrive.

1. Скачайте REANE-MeshDrive-Manager-v3.1.0-Windows.zip и распакуйте в любую папку.
2. Дважды щёлкните Run-MeshDrive-Manager.cmd — окно графического мастера откроется автоматически.
3. Выберите букву диска и нажмите «Подключить» (при первом запуске мастер при необходимости предложит настройку Firewall и Root CA).

### Запуск одной командой
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://trust.reane.com.ua/api/verification/ecosystem/software/download/VRF-SW-MD2026?format=zip -OutFile MeshDrive-Manager.zip; Expand-Archive MeshDrive-Manager.zip -DestinationPath .\REANE-MeshDrive-Manager -Force; Start-Process .\REANE-MeshDrive-Manager\Run-MeshDrive-Manager.cmd"
```

---

## 🛡️ Безопасность, подпись и защита от модификации (Anti-Tamper)

- **Обязательная проверка при запуске (`REANE Trust Integrity Guard`):** перед запуском проверяется криптографическая подпись (`Authenticode` / `PKCS#7`), наличие корневого сертификата **REANE Ecosystem Trust Root CA** на ПК (если не установлен — лаунчер предлагает установить его в 1 клик) и точное совпадение `SHA-256` с официальным реестром REANE Trust.
- **Защита от модификации:** если исходный код был изменён пользователем (Open-Source MIT) или повреждён/подменён, хеш и подпись больше не совпадают — лаунчер **блокирует запуск (`Exit 99`)** с понятным предупреждением и ссылкой на официальный оригинал.
- **Цифровая подпись:** `Microsoft Windows Authenticode SIP V1 + RFC 3161 TSA (REANE Code Signing CA)`
- **Издатель:** `REANE Official Release Signer` (Root CA SHA-1: `11E7E4087D771BE3FF4582C8E8045680A966ABDB`)
- **ClamAV Enterprise Daemon (3.6M+ сигнатур):** `CLEAN` (основной файл и ZIP-архив)
- **VirusTotal v3:** [0/62 — открыть живой отчёт ↗](https://www.virustotal.com/gui/file/992c04c48efe3433861dce59d631b0e490f9bb88e5e8aa3eb5fb31d044e10975)
- **ZIP SHA-256:** `86ec32722c6c939084684bbfda2ace894f2b3a791a86e3fa2fb66b3267165420`

### Состав комплекта (`REANE-MeshDrive-Manager-v3.1.0-Windows.zip`)

| Файл | Назначение | Размер | Статус | SHA-256 (префикс) |
|---|---|---:|---|---|
| `REANE-MeshDrive-Manager.ps1` | Подписанный WPF GUI мастер MeshDrive со встроенной самопроверкой подписи и хеша | `115506` B | `Signed` | `992c04c48efe3433…` |
| `Run-MeshDrive-Manager.cmd` | Защищённый лаунчер WPF GUI: проверка подписи, Root CA и SHA-256 перед запуском | `6900` B | `Signed` | `4020c391794916e8…` |
| `REANE-Verify-Integrity.ps1` | Подписанный модуль криптографической проверки подписи, Root CA и защиты от модификации | `21211` B | `Signed` | `2b6c37c758da879b…` |
| `Install-REANE-RootCA.cmd` | Установка корневого сертификата REANE Root CA в 1 клик | `6478` B | `Signed` | `0ba383aade72028c…` |
| `REANE-Root-CA.cer` | Корневой сертификат REANE Ecosystem Trust Root CA | `2021` B | `Verified` | `75ec24fae324f957…` |
| `LICENSE` | Свободная открытая лицензия MIT | `1099` B | `Verified` | `e8ba080ac2d7da92…` |
| `README.md` | Краткая инструкция и описание защиты целостности | `1236` B | `Verified` | `fe30fcca7ea3f810…` |
| `SHA256SUMS.txt` | Контрольные суммы SHA-256 всех файлов комплекта | `604` B | `Verified` | `3aad4f79addac2a2…` |

---

## 🔒 Приватность и прозрачная телеметрия (Zero-PII)

- Исходный код полностью открыт под лицензией **MIT**.
- Умный лаунчер выполняет один неблокирующий анонимный запрос счётчика запусков (`artifact_id`, `version`, `platform`) на `trust.reane.com.ua` (таймаут 2 сек) для статистики и проверки обновлений — **без имён ПК, логинов, файлов и сырых IP**.
- Чтобы полностью отключить учёт запусков, задайте переменную окружения:
  ```cmd
  set REANE_NO_TELEMETRY=1
  ```

## 📄 Лицензия

Распространяется свободно по лицензии [MIT License](./LICENSE) © 2026 REANE Network.
