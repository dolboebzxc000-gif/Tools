# Tools — мелкие утилиты для реверса/отладки

Четыре .NET 8 консольных инструмента для работы с HWID-спуфером и Roblox/ROB RUN.
Сборка/запуск из корня:

```powershell
dotnet run --project Tools\DiskProbe -- [vol]
dotnet run --project Tools\HwidCtl -- status
dotnet run --project Tools\MetaDump -- <mode> [search] [out] [files...]
dotnet run --project Tools\Probe
```

| Инструмент | Что делает |
|---|---|
| **DiskProbe** | Показывает, что видит защита, когда спрашивает storage-стек: `STORAGE_DEVICE_DESCRIPTOR` + ATA IDENTIFY по каждому физическому диску. `DiskProbe vol` — то же через `\\.\C:`. Используется для проверки kernel-хука `rrhwid`. |
| **HwidCtl** | Обёртка над драйвером `rrhwid` (dev-harness для UI спуфера): `status`, `hook <devicePath>` (напр. `\Device\Harddisk0\DR0`), `unhook`, `set <vendor> <product> <serial>`, `spoof <devicePath>`. Magic `0x44574852` (`RHWD`). Требует замапленный драйвер. |
| **MetaDump** | dnlib-утилита: листит совпадающие типы в dummy-DLL сборках с полями, оффсетами (Cpp2IL-атрибуты) и static-флагами. Аргументы: `MetaDump <mode> [search] [out] [files...]`; без файлов берёт `*.dll` из текущей папки. |
| **Probe** | Read-only attach probe для ROB RUN + EAC: ищет процесс игры и проверяет, можно ли открыть его и прочитать модули/память из обычного外部 процесса. Ничего не пишет и не инжектит. |

Пребилдов нет — только исходники (`.csproj` + `Program.cs`).
