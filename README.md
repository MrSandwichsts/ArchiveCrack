# ArchiveCrack

GPU password recovery for RAR, ZIP and 7z archives, built on top of [hashcat](https://hashcat.net)
and [John the Ripper](https://www.openwall.com/john/). PowerShell orchestration for Windows.

> Use this only on archives you own or are explicitly authorized to test.

---

## English

### What it does

ArchiveCrack recovers a forgotten password for a RAR, ZIP or 7z archive in three steps:

1. The matching extractor (`rar2john`, `zip2john` or `7z2john`) reads the archive header and
   extracts the small password verifier block.
2. hashcat runs that verifier on your GPU and tests password candidates against it.
3. The script walks a staged plan (dictionary, then dictionary with mutation rules, then
   brute force masks) and stops the moment the password is found.

Supported formats and the hashcat mode chosen automatically:

| Format | hashcat mode |
| --- | --- |
| RAR3 with encrypted headers (-hp) | 12500 |
| RAR3 with encrypted data (-p) | 23700 |
| RAR5 | 13000 |
| 7-Zip | 11600 |
| ZIP (WinZip AES) | 13600 |
| ZIP (legacy PKZIP) | 17200 |

**Privacy by design.** The tool never opens, lists or extracts the files inside the archive.
It only works with the tiny verifier from the header, so the contents stay private the whole
time. When the password is found it is printed to your console and saved to a local file. What
you do with the archive after that is up to you.

### Requirements

* Windows with PowerShell 5.1 or newer.
* An NVIDIA or AMD GPU with current drivers (hashcat also runs on CPU, just slower).
* About 600 MB of free space for the tools and the rockyou wordlist.
* For 7z archives only: Perl, used to run `7z2john.pl`. Git for Windows already ships one, so
  no extra install is usually needed.

### Install

```powershell
git clone https://github.com/MrSandwichsts/ArchiveCrack.git
cd ArchiveCrack
.\setup.ps1
```

`setup.ps1` downloads hashcat, John the Ripper and the rockyou wordlist into `tools\` and
`wordlists\`. Both folders are git ignored and never committed.

### Usage

```powershell
# simplest form (works for .rar, .zip and .7z)
.\crack.ps1 -Archive .\archive.rar
.\crack.ps1 -Archive .\secret.7z
.\crack.ps1 -Archive .\photos.zip

# wider brute force, and allow long passwords (slower)
.\crack.ps1 -Archive C:\data\backup.rar -MaxAlnum 7 -NoOptimized

# dictionary phases only, no brute force
.\crack.ps1 -Archive .\archive.rar -DictionaryOnly
```

Key options:

| Option | Meaning | Default |
| --- | --- | --- |
| `-Archive` | Path to the .rar file (required) | |
| `-Wordlist` | Path to a wordlist | `wordlists\rockyou.txt` |
| `-MaxDigits` | Longest digit only mask | `10` |
| `-MaxAlnum` | Longest letters plus digits mask | `6` |
| `-NoOptimized` | Disable the fast kernel so long passwords are not skipped | off |
| `-DictionaryOnly` | Skip the brute force masks | off |

### How it performs

The archive format decides everything. RAR3 and RAR5 both derive the key with a deliberately
slow function (many thousands of SHA rounds per guess), so raw throughput is low on purpose.
As a rough guide, a mid range GPU does tens of thousands of guesses per second for RAR3.

That means:

* A normal human chosen password (a word, a name, a date, a common password, or a small
  variation of one) is often found in the dictionary phases within minutes or a few hours.
* A short password (up to six to eight characters, limited character set) is reachable by brute
  force in hours or days.
* A long random password (twelve or more characters with a full character set) is not
  realistically recoverable. No amount of consumer hardware changes that.

The faster your password memory, the faster the result. If you remember the length or the
character set, narrow the masks (`-MaxDigits`, `-MaxAlnum`) so the run spends time where it
matters.

### Can Rust make it faster?

Short answer: rewriting this orchestrator in Rust gives no speedup for the actual cracking.

The heavy work is not in this script. It is inside hashcat, whose kernels already run on the
GPU in hand written C, CUDA and OpenCL. This PowerShell file only chooses attacks and reads a
result file. Porting it to Rust (or C, or Go) would change a few milliseconds of glue around a
job that runs for hours, so the password still arrives at the same time.

Where real speed actually comes from:

* **Native CUDA instead of the OpenCL fallback.** Installing the CUDA Toolkit lets hashcat use
  its native CUDA backend, which is often clearly faster than OpenCL on NVIDIA cards. This is
  usually the single biggest win and needs no code at all.
* **A current hashcat build** that knows your GPU architecture.
* **Smarter attacks, not faster glue.** A targeted wordlist, good rules, and masks that match
  what you remember cut the search space far more than any language choice.

A Rust rewrite would make sense only for a self contained tool that does its own GPU kernels,
which means reimplementing what hashcat already does well. For password recovery, driving
hashcat is the right design.

### Legal

Recovering the password of an archive you own is legitimate. Using these techniques against
data you do not own or are not authorized to test may be illegal. You are responsible for how
you use this tool.

---

## Русский

### Что это

ArchiveCrack восстанавливает забытый пароль к архиву RAR, ZIP или 7z в три шага:

1. Подходящий экстрактор (`rar2john`, `zip2john` или `7z2john`) читает заголовок архива и
   достаёт небольшой проверочный блок пароля.
2. hashcat запускает этот блок на видеокарте и проверяет против него варианты паролей.
3. Скрипт идёт по плану (словарь, затем словарь с правилами мутаций, затем перебор по маскам)
   и останавливается сразу, как только пароль найден.

Поддерживаемые форматы и режим hashcat, который выбирается автоматически:

| Формат | Режим hashcat |
| --- | --- |
| RAR3 с шифрованными заголовками (-hp) | 12500 |
| RAR3 с шифрованными данными (-p) | 23700 |
| RAR5 | 13000 |
| 7-Zip | 11600 |
| ZIP (WinZip AES) | 13600 |
| ZIP (старый PKZIP) | 17200 |

**Приватность заложена в дизайн.** Инструмент никогда не открывает, не перечисляет и не
распаковывает файлы внутри архива. Он работает только с крошечным проверочным блоком из
заголовка, поэтому содержимое всё время остаётся закрытым. Найденный пароль выводится в консоль
и сохраняется в локальный файл. Что делать с архивом дальше, решаете только вы.

### Требования

* Windows с PowerShell 5.1 или новее.
* Видеокарта NVIDIA или AMD со свежими драйверами (hashcat работает и на CPU, но медленнее).
* Около 600 МБ свободного места под инструменты и словарь rockyou.
* Только для архивов 7z: Perl, чтобы запустить `7z2john.pl`. В Git для Windows он уже есть,
  так что отдельно ставить обычно не нужно.

### Установка

```powershell
git clone https://github.com/MrSandwichsts/ArchiveCrack.git
cd ArchiveCrack
.\setup.ps1
```

`setup.ps1` скачивает hashcat, John the Ripper и словарь rockyou в папки `tools\` и
`wordlists\`. Обе папки в git игнорируются и не попадают в репозиторий.

### Использование

```powershell
# самый простой вариант (работает для .rar, .zip и .7z)
.\crack.ps1 -Archive .\archive.rar
.\crack.ps1 -Archive .\secret.7z
.\crack.ps1 -Archive .\photos.zip

# более широкий перебор, с разрешением длинных паролей (медленнее)
.\crack.ps1 -Archive C:\data\backup.rar -MaxAlnum 7 -NoOptimized

# только словарные фазы, без перебора
.\crack.ps1 -Archive .\archive.rar -DictionaryOnly
```

Основные параметры:

| Параметр | Смысл | По умолчанию |
| --- | --- | --- |
| `-Archive` | Путь к файлу .rar (обязательный) | |
| `-Wordlist` | Путь к словарю | `wordlists\rockyou.txt` |
| `-MaxDigits` | Максимальная длина чисто цифровой маски | `10` |
| `-MaxAlnum` | Максимальная длина маски буквы плюс цифры | `6` |
| `-NoOptimized` | Отключить быстрое ядро, чтобы не пропускать длинные пароли | выкл |
| `-DictionaryOnly` | Пропустить перебор по маскам | выкл |

### Про скорость

Всё решает формат архива. И RAR3, и RAR5 получают ключ намеренно медленной функцией (тысячи
раундов SHA на каждую догадку), поэтому скорость заведомо низкая. Грубый ориентир: средняя
видеокарта делает десятки тысяч догадок в секунду для RAR3.

Отсюда следует:

* Обычный человеческий пароль (слово, имя, дата, популярный пароль или его небольшая вариация)
  часто находится на словарных фазах за минуты или несколько часов.
* Короткий пароль (до шести или восьми символов, ограниченный набор) достижим перебором за часы
  или дни.
* Длинный случайный пароль (двенадцать и более символов с полным набором) восстановить
  практически нереально. Никакое домашнее железо этого не меняет.

Чем точнее вы помните пароль, тем быстрее результат. Если помните длину или набор символов,
сузьте маски (`-MaxDigits`, `-MaxAlnum`), чтобы перебор тратил время там, где это осмысленно.

### Ускорит ли переписывание на Rust

Коротко: переписать этот оркестратор на Rust не даст прироста в самом переборе.

Тяжёлая работа не в этом скрипте. Она внутри hashcat, чьи ядра уже работают на видеокарте на
написанных вручную C, CUDA и OpenCL. Этот файл на PowerShell лишь выбирает атаки и читает файл
с результатом. Перенос на Rust (или C, или Go) изменит пару миллисекунд обвязки вокруг задачи,
которая идёт часами, так что пароль появится в то же самое время.

Откуда берётся реальная скорость:

* **Нативный CUDA вместо запасного OpenCL.** Установка CUDA Toolkit позволяет hashcat
  использовать нативный бэкенд CUDA, который на картах NVIDIA часто заметно быстрее OpenCL. Это
  обычно самый большой выигрыш, и кода не требует вовсе.
* **Свежая сборка hashcat**, которая знает вашу архитектуру видеокарты.
* **Умные атаки, а не быстрая обвязка.** Точный словарь, хорошие правила и маски под то, что вы
  помните, сокращают пространство поиска гораздо сильнее любого выбора языка.

Переписывание на Rust имело бы смысл только для самостоятельного инструмента со своими GPU
ядрами, а это значит заново сделать то, что hashcat уже делает хорошо. Для восстановления
паролей правильный дизайн это управлять hashcat.

### Правовая оговорка

Восстановление пароля к собственному архиву законно. Применение этих методов к данным, которые
вам не принадлежат или на проверку которых у вас нет прав, может быть незаконным. Ответственность
за использование инструмента лежит на вас.
