<div align="center">

<img src=".meta/logo.png" width=300>

# 🩸 BlueVein

### *Забудьте о повторном сопряжении Bluetooth-устройств*
**Dual-boot без головной боли**

<br>

[![Issues](https://img.shields.io/github/issues/meowrch/BlueVein?color=ffb29b&labelColor=1C2325&style=for-the-badge)](https://github.com/meowrch/BlueVein/issues)
[![Stars](https://img.shields.io/github/stars/meowrch/BlueVein?color=fab387&labelColor=1C2325&style=for-the-badge)](https://github.com/meowrch/BlueVein/stargazers)
[![License](https://img.shields.io/github/license/meowrch/BlueVein?color=FCA2AA&labelColor=1C2325&style=for-the-badge)](./LICENSE)


[![README RU](https://img.shields.io/badge/README-RU-blue?color=cba6f7&labelColor=cba6f7&style=for-the-badge)](./README.ru.md)
[![README ENG](https://img.shields.io/badge/README-ENG-blue?color=C9CBFF&labelColor=1C2325&style=for-the-badge)](./README.md)

[🚀 Быстрый старт](#quick-start) -  [⚡ Как работает](#how-it-works) - [🔬 Технические детали](#technical-details) -  [💬 Поддержка](#support)

</div>

***

## 🎯 Проблема, которую мы решили

### **Знакомая ситуация?**

<table> 
  <tr> 
  <td>
  
🎧 **Вы в Windows** 

Подключили Bluetooth-наушники → Работают отлично!

</td> 
  </tr> 
  <tr> 
  <td>

🔄 **Перезагрузка в Linux**

Наушники не работают → Нужно **заново сопрягать**

</td> 
  </tr>
  <tr> 
  <td>

🔁 **Вернулись в Windows**

Наушники снова не работают → **Опять сопрягать**

</td> 
  </tr>
</table>

> [!CAUTION]
> **Этот ад повторяется КАЖДЫЙ раз** при переключении между ОС. \
> С наушниками. С мышью. С клавиатурой. С геймпадом. Со всеми устройствами.

> [!NOTE]
> Интересный факт. На перенастройку bluetooth устройств при переключении между OC ты обычно тратишь от 1-ой до 3-х минут. \
> **3 минуты × 3 переключения в день × 250 рабочих дней = 37,5 часа в год.**


### **BlueVein — это решение:**

Сопрягаете устройство **один раз** в любой ОС. \
Переключаетесь между Windows и Linux. \
BlueVein автоматически синхронизирует ключи сопряжения. Повторное подключение
зависит от Bluetooth-стека каждой ОС: правильные ключи сами по себе не исправят
ошибку подключения на хосте.

Если имя устройства известно хотя бы одной ОС, BlueVein хранит его в общей
записи. Windows читает кэш имён BTHPORT, а при его отсутствии — отображаемое
имя из PnP: для давних LE-сопряжений это часто единственный источник. Linux
читает `Name` из BlueZ, а при его отсутствии — пользовательский `Alias`, и
применяет общее имя как `Name` при импорте или обновлении сопряжения, сохраняя
локальный `Alias`. Найденное позже имя добавляется в существующую запись, даже
если ключи этого устройства импортировать нельзя. В журнале устройства
обозначаются адресом и именем. Имена необязательны: старые общие файлы и
устройства без известного имени остаются рабочими.

## 🌟 Почему BlueVein?

<div align="center">

| Особенность | Что это дает вам |
|:---:|:---|
| 🔄 **Двусторонняя работа** | Изменения в любой ОС мгновенно синхронизируются |
| 🚀 **Нулевая настройка** | Установили → Запустили → Забыли о проблеме |
| 💾 **Доступ к EFI** | В Linux использует смонтированную EFI-файловую систему, если она доступна; иначе [fat32-raw](https://github.com/meowrch/fat32-raw) |
| 🛡️ **Безопасность** | Работает на системном уровне с правами администратора |
| 📡 **Реал-тайм мониторинг** | Отслеживает изменения моментально |
| 🔍 **Периодическая проверка** | Оба сервиса каждые 30 секунд проверяют обновления от другой ОС |

</div>

## <a name="quick-start"></a>🚀 Как начать пользоваться?

### Linux

#### Вариант 1: Arch Linux (AUR)

```bash
# Установка через AUR
yay -S bluevein-bin

# Запуск сервиса
sudo systemctl enable --now bluevein

# Проверка статуса
sudo systemctl status bluevein
```

#### Вариант 2: Модуль NixOS

С использованием Flake:

```nix
{
  inputs.bluevein.url = "github:meowrch/BlueVein";

  outputs = { self, nixpkgs, bluevein, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        bluevein.nixosModules.default
        {
          services.bluevein.enable = true;

          # Опционально: зафиксировать EFI-устройство стабильным путем
          services.bluevein.efiDevice = "/dev/disk/by-uuid/A1B2-C3D4";
        }
      ];
    };
  };
}
```

```bash
# Применить конфигурацию NixOS
sudo nixos-rebuild switch --flake .#my-host
```

Без использования Flake:

```nix
{
  imports = [ /path/to/BlueVein/nix/module.nix ];

  services.bluevein.enable = true;
  # services.bluevein.efiDevice = "/dev/disk/by-uuid/A1B2-C3D4";
}
```

#### Вариант 3: Ручная сборка (любой дистрибутив)

```bash
# 1. Клонируем и собираем
git clone https://github.com/meowrch/BlueVein.git
cd BlueVein
cargo build --release

# 2. Устанавливаем
sudo cp target/release/bluevein /usr/bin/
sudo cp ./systemd/bluevein.service /etc/systemd/system/

# 3. Запускаем
sudo systemctl daemon-reload
sudo systemctl enable --now bluevein

# 4. Проверяем
sudo systemctl status bluevein
```

> [!TIP]
> **Указание EFI-устройства:**
> По умолчанию BlueVein автоматически определяет EFI-раздел. Если у вас несколько EFI-разделов или нестандартная конфигурация, используйте переменную окружения `BLUEVEIN_EFI_DEVICE`:
> ```bash
> # Для systemd-сервиса (отредактируйте /etc/systemd/system/bluevein.service)
> Environment="BLUEVEIN_EFI_DEVICE=/dev/disk/by-uuid/XXXX-XXXX"
>
> # Или для ручного запуска
> sudo BLUEVEIN_EFI_DEVICE=/dev/disk/by-uuid/XXXX-XXXX bluevein
> ```
>
> ⚠️ **Используйте стабильные идентификаторы устройств!** Пути типа `/dev/nvme0n1p1` или `/dev/sda1` могут меняться между перезагрузками (особенно в multiboot-конфигурациях). Всегда используйте стабильные идентификаторы из `/dev/disk/by-*`.
> 
> **Как найти стабильный путь к вашему EFI-разделу:**
> ```bash
> # Найдите UUID EFI-раздела
> lsblk -f | grep vfat
> 
> # Затем используйте один из стабильных путей:
> ls -l /dev/disk/by-uuid/      # UUID файловой системы (рекомендуется)
> ls -l /dev/disk/by-partuuid/  # UUID раздела
> ls -l /dev/disk/by-id/        # ID устройства
> ```
>
> **Примеры стабильных путей:**
> - `/dev/disk/by-uuid/A1B2-C3D4` — UUID файловой системы (рекомендуется)
> - `/dev/disk/by-partuuid/12345678-1234-...` — UUID раздела
> - `/dev/disk/by-id/nvme-Samsung_SSD_...-part1` — ID устройства

### Windows

#### Вариант 1: Готовый релиз

1. Перейдите в [Releases](https://github.com/meowrch/BlueVein/releases)
2. Скачайте `bluevein.exe` из последнего релиза
3. Откройте PowerShell от Администратора
4. Выполните:

```powershell
# Установка и запуск
.\bluevein.exe install
.\bluevein.exe start

# Проверка
Get-Service BlueVeinService
```

#### Вариант 2: Ручная сборка

```powershell
# 1. Собираем
cargo build --release
cd target\release

# 2. Открываем PowerShell от Администратора

# 3. Устанавливаем и запускаем
.\bluevein.exe install
.\bluevein.exe start

# 4. Проверяем
Get-Service BlueVeinService
```

> [!TIP]
> **Указание EFI-устройства (Windows):**
> По умолчанию BlueVein автоматически определяет EFI-раздел. Для указания конкретного устройства используйте переменную окружения `BLUEVEIN_EFI_DEVICE`:
> ```powershell
> # Для ручного запуска
> $env:BLUEVEIN_EFI_DEVICE="\\?\Volume{GUID}\"
> .\bluevein.exe
>
> # Для установки сервиса с переменной окружения
> [System.Environment]::SetEnvironmentVariable('BLUEVEIN_EFI_DEVICE', '\\?\Volume{GUID}\', 'Machine')
> .\bluevein.exe install
> .\bluevein.exe start
> ```
>
> **Формат устройства Windows:**
> - `\\?\Volume{GUID}\` — Путь через GUID тома
>
> **Как найти своё EFI-устройство:**
> ```powershell
> # Вывести список всех разделов и найти EFI
> Get-Partition | Where-Object {$_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'} | Get-Volume | Select-Object DriveLetter, FileSystemLabel, FileSystemType, DriveType, HealthStatus, OperationalStatus, SizeRemaining, Size, UniqueId
> # or simply: mountvol
> ```

### macOS

BlueVein на macOS синхронизирует ключи устройств, **уже сопряжённых в
macOS**, и импортирует **classic-сопряжения (BR/EDR)**, созданные в другой ОС:
он записывает элемент `MobileBluetooth` в System Keychain (или запись
`LinkKeys` на 10.13–11), затем перезапускает bluetoothd, который заново
строит список устройств по этим элементам. Dual-mode-запись импортируется
только как classic; LE-часть пропускается с предупреждением. Создание
LE-сопряжений пока не поддерживается (нужна приватная `paired.db`);
существующие LE-сопряжения обновляются на месте. Поддерживаются Intel и
Apple Silicon.

| macOS | Хранилище ключей | Примечания |
|---|---|---|
| 10.13 – 11 | `com.apple.bluetoothd.plist` в домашнем каталоге root | запись требует SIP off и перезагрузки |
| 12.0 – 26/27 | `/Library/Keychains/System.keychain` | запись работает при SIP on |

На macOS 14.4–15.x `launchctl kickstart -k` для bluetoothd запрещён, поэтому
BlueVein перезапускает его через `pkill bluetoothd`, что работает при SIP on.
На macOS 26/27 при включённом SIP запрещён и `pkill`: импортированные ключи
применятся после перезагрузки. Коротко: **для записи ключей на 10.13–11 нужны
SIP off и перезагрузка; на macOS 12+ запись работает при SIP on, и только на
26/27 SIP off нужен, чтобы применить ключи без перезагрузки.**

**Общий носитель (ESP).** На Intel ESP уже есть: BlueVein находит её через
`diskutil list -plist` и монтирует сам. У Apple Silicon в штатной раскладке ESP
нет: установите Asahi Linux (его установщик создаёт FAT32 ESP), используйте
внешний FAT32/exFAT-носитель или укажите путь к FAT32-образу:

```bash
sudo BLUEVEIN_EFI_DEVICE=/Volumes/ESP bluevein sync-once
sudo BLUEVEIN_EFI_DEVICE=/path/to/esp.img bluevein sync-once
```

Также принимаются каталог, `/dev/diskXsY` и `diskXsY`. Doctor никогда не монтирует
тома, и `install` тоже не монтирует ESP: он только копирует бинарник и ставит
LaunchDaemon. ESP используется при запуске синхронизации (резолвер EFI смонтирует
её при необходимости), то есть в `sync-once` или установленной службе;
FAT32-образ или каталог задаются через `BLUEVEIN_EFI_DEVICE`.

**Установка и управление службой:**

```bash
# Соберите бинарник (или возьмите релиз), затем:
sudo ./bluevein install   # /usr/local/libexec, /usr/local/bin, LaunchDaemon
sudo ./bluevein start
bluevein status           # root не нужен

sudo ./bluevein stop
sudo ./bluevein uninstall # состояние и логи сохраняются
```

LaunchDaemon `com.bluevein.daemon` запускает бинарник с `--service`; launchd
пишет вывод в `/Library/Logs/BlueVein/bluevein.log`. Лог macOS ведётся в UTC.
`BLUEVEIN_EFI_DEVICE` не передаётся службе автоматически: добавьте его в
`EnvironmentVariables` plist, если ESP нужно указать явно.

Разовые команды: `sudo bluevein audit-sync` (или `--audit-sync`) показывает
план синхронизации без изменения ключей, а `sudo bluevein repair-efi-only`
публикует локально сохранённые ключи на ESP без локальной записи.

Релизные бинарники подписаны ad-hoc (без Developer ID и нотаризации), поэтому у
скачанного файла появится атрибут `com.apple.quarantine`. `install` снимает его
с копий, которые создаёт сам; если кладёте бинарник вручную, сначала выполните
`xattr -d com.apple.quarantine ./bluevein`.

**Диагностика.** `bluevein doctor` (с `sudo` — для ACL Keychain, ESP и службы)
печатает read-only отчёт с `✔`/`!`/`✖` и кодом выхода 0/1. Проверяются версия
macOS и хранилище, SIP, ESP/`BLUEVEIN_EFI_DEVICE`, System Keychain (без вывода
секретов), контроллер и устройства из `system_profiler`, `bluetoothd`,
launchd-задание и лог. Команда ничего не меняет в системе.

**Отчёт selftest.** `bluevein selftest` пишет Markdown-отчёт в
`/tmp/bluevein-selftest-<timestamp>.md`: те же безопасные проверки плюс сводка
по аккаунтам и полям Keychain (только имена и размеры, без значений). С `sudo`
и `--classic-import-test` выполняется обратимый classic-тест; с
`--le-import-test` — экспериментальный LE-тест с бэкапом `paired.db`
(включая WAL/SHM), одной тестовой строкой и её удалением. `--include-logs`
добавляет последние 200 строк лога с редактированием длинных hex-строк.

Пошаговая инструкция для тестировщиков на реальном Mac:
[docs/macos-community-test.md](docs/macos-community-test.md).

**Что нельзя проверить без реального Mac** (здесь только юнит-тесты и
кросс-сборка): фактическое сопряжение, ACL Keychain, выживают ли ключи после
`stop → запись → перезагрузка` на 10.13–11, гонки `launchctl`. Чек-лист для
владельца:

- `sudo bluevein doctor` до и после установки службы;
- сопрягите устройство в macOS, выполните `bluevein sync-once`, проверьте
  `bluevein.json` на ESP и импорт ключа в другой ОС;
- сопрягите classic-устройство в другой ОС, запустите BlueVein на macOS и
  проверьте, что после перезапуска bluetoothd оно показано как сопряжённое
  (импорт LE пока не поддерживается);
- на 10.13–11 проверьте, что ключ выживает после перезагрузки (иначе считайте
  режим read-only/export-only);
- на 12+ проверьте результат ACL Keychain и обновление ключа без перезагрузки;
- подтвердите порядок байт IRK через `tools/macos-irk-check.py` (см.
  [docs/macos.md](docs/macos.md)).

## ⌨️ Управление сервисом

### Linux

```bash
# Запуск/остановка/перезапуск
sudo systemctl start bluevein
sudo systemctl stop bluevein
sudo systemctl restart bluevein

# Статус и логи
sudo systemctl status bluevein
sudo journalctl -u bluevein -f

# Автозапуск
sudo systemctl enable bluevein   # включить
sudo systemctl disable bluevein  # выключить
```

### Windows

```powershell
# Управление сервисом
.\bluevein.exe start      # Запустить
.\bluevein.exe stop       # Остановить
.\bluevein.exe install    # Установить
.\bluevein.exe uninstall  # Удалить

# Или через net
net start BlueVeinService
net stop BlueVeinService

# Проверка статуса
Get-Service BlueVeinService
```

### macOS

```bash
sudo bluevein install     # Установить LaunchDaemon и бинарники
sudo bluevein start       # Загрузить/запустить службу
sudo bluevein stop        # Остановить службу
sudo bluevein uninstall   # Удалить задание и бинарники (состояние и логи остаются)
bluevein status           # Статус launchctl
bluevein doctor           # Read-only диагностика (sudo — для keychain/ESP)
bluevein selftest         # Markdown-отчёт; sudo + --classic-import-test/--le-import-test
```

Лог: `/Library/Logs/BlueVein/bluevein.log` (время в UTC).

## <a name="how-it-works"></a>🔥 Как это работает?

### Архитектура системы

```mermaid
graph TB
    subgraph Windows
        WinBT[Registry Bluetooth]
        WinMonitor[BlueVein Monitor]
    end
    
    subgraph Linux
        LinuxBT[BlueZ Bluetooth]
        LinuxMonitor[BlueVein Monitor]
    end
    
    subgraph EFI["EFI Partition"]
        Config[bluevein.json]
    end
    
    WinBT <-->|Отслеживание изменений| WinMonitor
    LinuxBT <-->|Отслеживание изменений| LinuxMonitor
    
    WinMonitor <-->|Чтение/Запись ключей| Config
    LinuxMonitor <-->|Чтение/Запись ключей| Config
    
    style Config fill:#89b4fa,stroke:#313244,stroke-width:2px,color:#1e1e2e
    style WinMonitor fill:#f38ba8,stroke:#313244,stroke-width:2px,color:#1e1e2e
    style LinuxMonitor fill:#a6e3a1,stroke:#313244,stroke-width:2px,color:#1e1e2e
```

### Алгоритм синхронизации

```mermaid
sequenceDiagram
participant OS as Операционная система
participant Monitor as BlueVein Monitor
participant EFI as EFI/bluevein.json

Note over OS,EFI: 1️⃣ Загрузка системы
Monitor->>EFI: Читает ключи из EFI
Monitor->>OS: Читает локальные устройства
Monitor->>OS: Обновляет ключи устройств из EFI, если они отличаются
Monitor->>EFI: Добавляет новые устройства из ОС в EFI

Note over OS,EFI: 2️⃣ Новое сопряжение устройства
OS->>Monitor: Событие: новое устройство
Monitor->>EFI: Читает текущий bluevein.json
Monitor->>EFI: Добавляет/обновляет ключ устройства

Note over OS,EFI: 3️⃣ Периодическая проверка (каждые 30 сек)
Monitor->>EFI: Проверяет изменения от другой ОС
Monitor->>OS: Применяет новые ключи к существующим устройствам
```


### Ключевые принципы работы

- **При загрузке:** BlueVein проверяет ключи в EFI и обновляет их для устройств, которые есть в системе. Новые устройства из системы добавляются в EFI
- **При новом сопряжении:** Ключ моментально сохраняется в EFI и доступен для другой ОС
- **При удалении:** Если сопряжение исчезло после того, как BlueVein наблюдал его в этой ОС, в EFI появляется отметка об ожидающем удалении. Другая ОС удаляет сопряжение только при совпадении ключей, после чего запись EFI очищается. Отсутствие сопряжения при запуске не считается удалением. Неудачное удаление не останавливает синхронизацию остальных устройств: отметка сохраняется, ошибка сообщается после цикла, и попытка повторяется. Переход между Classic и LE без общего сравнимого ключа требует ручного разрешения отметки. Если в EFI уже находится другое поколение сопряжения, оно сохраняется и может быть импортировано снова вместо удаления непроверенного сопряжения. Если Windows сообщает, что такого сопряжённого устройства у неё нет, удаляются только остатки ключей в BTHPORT. Подробности — в [описании протокола](docs/windows-le-sync.md#pairing-removal-protocol-candidate-2026-09-20).
- **Периодически:** Оба сервиса сначала экспортируют ожидающие локальные изменения, затем каждые 30 секунд проверяют EFI и применяют обновления ключей из другой ОС

## <a name="technical-details"></a>🔬 Технические детали

### Поддержка Bluetooth LE

BlueVein полностью поддерживает устройства Bluetooth Low Energy со всеми типами ключей:

| Тип ключа | Назначение | Поддержка |
|----------|---------|-------|
| **LTK** | Долгосрочный ключ — основной ключ шифрования | ✅ Полная |
| **Периферийный LTK** | LTK для устройства в роли периферийного устройства | ✅ Полная |
| **IRK** | Ключ разрешения идентичности — для конфиденциальности (случайный MAC) | ✅ Полная |
| **CSRK** | Ключ разрешения подписи соединения — для подписи данных | ✅ Полная |
| **AddressType** | Тип адреса (публичный/случайный) | ✅ Полная |

### Архитектура доступа к EFI

BlueVein использует **`EfiContext`** для управления доступом к EFI-разделу:

- **Автоматическое определение:** По умолчанию BlueVein автоматически находит EFI-раздел по стандартным точкам монтирования (`/boot/efi`, `/efi`, `/boot` на Linux)
- **Ручное указание:** Через переменную окружения `BLUEVEIN_EFI_DEVICE` можно явно указать устройство
- **Двухуровневый доступ:**
  1. Сначала проверяется смонтированный EFI-раздел (быстрее, без кэша)
  2. Если не найден — используется прямой доступ через `fat32-raw`

**Преимущества подхода:**
- Гибкость в сложных конфигурациях (несколько EFI-разделов, RAID, LVM)
- Обратная совместимость (работает без указания устройства)
- Кроссплатформенность (Linux и Windows используют единый интерфейс)

### Решения по архитектуре

**Устройства с двумя режимами:**
BlueVein автоматически объединяет классические и LE-ключи для устройств, поддерживающих оба режима (например, многие Bluetooth-наушники).

**CSRK SignCounter:**
- Windows не сохраняет SignCounter в реестре — он хранится только в памяти драйвера.
- BlueVein хранит счетчик в `bluevein.json` и берет MAX значение во время синхронизации.
- Это предотвращает откат счетчика и защищает от атак повторного воспроизведения.

### Известные ограничения

**CSRK SignCounter в Windows:**
Стек Bluetooth Windows не сохраняет SignCounter в реестре. BlueVein обходит эту проблему, сохраняя его в `bluevein.json`, но частое переключение ОС может снизить точность.

**Влияние:** минимальное. Современные устройства LE (клавиатуры, мыши, наушники, геймпады) используют LTK для зашифрованных соединений, а не CSRK для подписи данных. Проблема может затронуть только определенные устройства IoT, использующие незашифрованные соединения с подписью.

**Решение:** если устройство не подключается автоматически после синхронизации, повторите сопряжение один раз. Счетчик сбросится, и все будет работать.

## 📚 FAQ

### Это не сломает мой Bluetooth?
Нет. BlueVein только читает и записывает ключи сопряжения. Он не трогает драйверы и системные файлы.

### Какие устройства поддерживаются?
**Любые Bluetooth-устройства**: наушники (AirPods, Sony, Bose), мыши (Logitech MX Master), клавиатуры, геймпады (Xbox, PS5).

**Протестировано на:**
- AirPods Pro 2
- Sony WH-1000XM5
- Logitech MX Master 3
- Xbox Series X Controller

### Мои данные в безопасности?
Да. Ключи сопряжения хранятся в EFI-разделе, доступ к которому есть только у root/admin. BlueVein работает с повышенными привилегиями, но [код открыт](https://github.com/meowrch/BlueVein) — можешь проверить сам.

### А если у меня BitLocker или LUKS-шифрование?
BlueVein работает независимо от шифрования дисков. EFI-раздел обычно не зашифрован и доступен до загрузки ОС.

### Работает ли с triple-boot?
Да. BlueVein синхронизирует ключи между **всеми** ОС на одной машине, не зависимо от количества.

### А если у меня уже стоит `bt-dualboot`?
BlueVein **полностью автоматический** и работает в реальном времени как фоновый сервис.

`bt-dualboot`, мало того, что требует ручных команд после каждого сопряжения, так и имеет несколько других недостатков, выявленных сообществом:
- **Падает на реальных устройствах.** Не поддерживает LE-клавиатуры. Крашится на некоторых конфигах.
- **Не работает с несколькими Bluetooth-адаптерами.** Если у тебя встроенный + внешний адаптер — получишь ошибку.
- **Требует** монтирования windows раздела.
- **Использует [хакерские методы](https://www.kali.org/tools/chntpw/)** изменения системного реестра Windows
- **Заброшен с 2022 года** — issues висят без ответов

---

## ⚒️ Решение проблем

| Проблема | Решение |
|---------|----------|
| ❌ **Сервис не запускается (Linux)** | Выполни `sudo systemctl status bluevein` и проверь логи: `sudo journalctl -u bluevein -n 50` |
| ❌ **Сервис не запускается (Windows)** | Убедись, что PowerShell запущен **от имени Администратора** |
| ❌ **Устройство всё равно не синхронизируется** | Проверь, что EFI-раздел смонтирован: `lsblk -f \| grep vfat` (Linux) или убедись, что сервис запущен |
| ❌ **Ключи совпадают, но Linux не подключается** | Проверь соединение LE/Classic и профиль HID отдельно. BlueVein синхронизирует ключи, но не сканирует и не подключает устройства. У BlueZ 5.87 есть [ошибка переподключения dual-mode устройств с приватным адресом](https://github.com/bluez/bluez/issues/2356), для которой нужен отдельный обход на хосте. |
| ❌ **Permission denied** | BlueVein требует root/admin. На Linux используй `sudo systemctl` или запускай сервис от root |

> [!TIP]
> **Всё ещё не работает?** \
> [Открой issue](https://github.com/meowrch/BlueVein/issues) с логами и информацией об ОС.

## <a name="support"></a>💬 Поддержка

### 🐛 Нашли баг?

1. Соберите логи:
   ```bash
   # Linux
   sudo journalctl -u bluevein -n 100 > bluevein_logs.txt
   
   # Windows
   C:/ProgramData/BlueVein/bluevein.log
   ```

2. [Создайте Issue](https://github.com/meowrch/BlueVein/issues) с подробным описанием и логами

### 💡 Есть идея?

Открывайте [Feature Request](https://github.com/meowrch/BlueVein/issues/new) — мы всегда рады улучшениям!

## 🤝 Contributing

Хотите улучшить BlueVein? Мы будем рады вашему вкладу!

1. Fork репозитория
2. Создайте feature-ветку (`git checkout -b feature/AmazingFeature`)
3. Commit изменений (`git commit -m 'Add some AmazingFeature'`)
4. Push в ветку (`git push origin feature/AmazingFeature`)
5. Откройте Pull Request

## 📄 Лицензия

BlueVein распространяется под **GPL-3.0-or-later**. Полный текст — в [LICENSE](LICENSE).

## ☕ Поддержать проект

<div align="center">

**Нравится BlueVein?** Помогите развитию проекта! 🚀

| 💎 Криптовалюта | 📬 Адрес |
|:---:|:---|
| **TON** | `UQB9qNTcAazAbFoeobeDPMML9MG73DUCAFTpVanQnLk3BHg3` |
| **Ethereum** | `0x56e8bf8Ec07b6F2d6aEdA7Bd8814DB5A72164b13` |
| **Bitcoin** | `bc1qt5urnw7esunf0v7e9az0jhatxrdd0smem98gdn` |
| **Tron** | `TBTZ5RRMfGQQ8Vpf8i5N8DZhNxSum2rzAs` |

<br>

*Каждый донат мотивирует продолжать развивать проект! ❤️*

</div>

## 📊 Статистика проекта

<a href="https://star-history.com/#meowrch/BlueVein&Date">
<picture>
<source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=meowrch/BlueVein&type=Date&theme=dark" />
<source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=meowrch/BlueVein&type=Date" />
<img alt="Star History Chart" src="https://api.star-history.com/svg?repos=meowrch/BlueVein&type=Date" />
</picture>
</a>

---

<div align="center">

**Сделано с ❤️ для Linux сообщества**

</div>
