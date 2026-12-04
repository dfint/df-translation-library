# Патчинг ELF64 в Linux

[Общий план и метрики покрытия](EXECUTABLE_PATCH_PLAN.md)

## Проверенная сборка

Steam `dwarfort` из `$HOME/.local/share/Steam/steamapps/common/Dwarf Fortress`.
SHA-256 оригинала `dwarfort.bak` —
`ad07aacd951442603090d6d74a718ab2c451b7a5e42f5e5441920a26dc69bb9f`.
SHA-256 проверочной копии на `74e4413` —
`ba06862ea735cdaff36497030fc4b2e833dfed768aef6aaf879b318bac83880a`.
Проверка этой копии статическая.

## Литералы и ссылки

- [elf.zig](src/executable/elf/elf.zig) ищет RIP-relative ссылки на начало и внутренние байты
  литералов без требования к выравниванию. [padding_patch.zig](src/executable/common/padding_patch.zig)
  проверяет известные формы передачи явной длины, в том числе отдельный шаблон `_M_replace`.
- [elf_relocation_patch.zig](src/executable/elf/elf_relocation_patch.zig) распознаёт формы
  конструкторов, `append`, `assign`, обёрток с `strlen` и потокового вывода. Ранний NUL
  разрешён после проверки всех ссылок. При частичном переносе неподтверждённые ссылки продолжают
  читать исходные байты. Подтверждённые полные ссылки и ссылки на суффиксы могут обрабатываться
  отдельно.
- Прямой вход между загрузкой длины и потребителем блокирует правку. Для `Fortress` и
  `Legends` проверенный шаблон `_M_replace` позволяет вынести самостоятельные суффиксы
  `Underground Fortress` и `Age of Legends`, даже когда длины совпадают.
- [elf_translation_section.zig](src/executable/elf/elf_translation_section.zig) добавляет
  `.dftr` и отдельный `PT_LOAD` только для чтения. При необходимости добавляется `.dfcp`
  с сегментом RX. Адреса исходных сегментов сохраняются.

## Строки, собранные в коде

- [elf_inline_copy.zig](src/executable/elf/elf_inline_copy.zig) восстанавливает текст веток
  главного меню из непосредственных операндов и RIP-relative SIMD-загрузок. Патчер проверяет
  общий буфер, потребителя и прямые входы. Если запись не помещается на месте, копирование
  выносится в `.dfcp`.
- [elf_allocated_copy.zig](src/executable/elf/elf_allocated_copy.zig) проверяет сборку строк
  перед `graphicst::addst` и `curses_text_boxst::add_paragraph`, включая скалярные записи,
  SIMD, `rep movs` и отдельные формы встроенного буфера. Для роста выделяемого объекта
  проверяются размер выделения, поля строки и освобождение. В условной форме новый размер
  передаётся только на пути сборки, как у ` Clear find results `.
- В главном меню сохраняется формула `центр - (длина - 1) / 2`. Заголовок выбора режима
  и кнопка возврата используют `центр - длина / 2`. Патчер учитывает пробелы из словаря.
  «Моды» занимает четыре клетки, как и оригинал, и использует обычную поправку главного меню.
- [elf_checked_append.zig](src/executable/elf/elf_checked_append.zig) распознаёт префикс
  `Histories of ` и цепочку дописываний через `__strcat_chk`. Он сохраняет выбор фрагментов
  и ограничивает запись ёмкостью каждого этапа, включая NUL и разделитель.

## Добавление через _M_mutate

[elf_branch_mutation.zig](src/executable/elf/elf_branch_mutation.zig) поддерживает несколько
форм с прямым вызовом и с выбором быстрого или медленного пути. Для разветвлённых форм
проверяются ёмкость, исходные байты быстрого пути, соответствующий вызов `_M_mutate`
и общий блок записи длины и NUL. Быстрый путь копирует перевод через `.dfcp`, а медленный
получает тот же текст и длину. Посторонние прямые входы в изменяемые блоки исключаются.

## Команды анализа

Использовать оригинал, JSONL по оригиналу и соответствующую пропатченную копию. Переменные
и файлы создаются [общими командами](EXECUTABLE_PATCH_PLAN.md#сборка-и-воспроизведение).
Для скриптов нужны GNU objdump и GNU nm.

```sh
"$cli" analyze_executable --source "$work/dwarfort" \
  --dictionary dfint_dictionary.csv --skip_untranslated > "$work/patched-analysis.jsonl"

python3 scripts/analyze_elf_assembly_coverage.py "$work/analysis.jsonl" \
  "$work/patched-analysis.jsonl" --original "$original" --coverage "$work/coverage.jsonl" \
  > "$work/assembled-remaining.json"

python3 scripts/analyze_elf_untranslated_calls.py "$original" \
  "$work/dwarfort" "$work/analysis.jsonl" > "$work/remaining-calls.json"
```

Для поиска дополнительных форм записей можно использовать
[analyze_assembled_strings.py](scripts/analyze_assembled_strings.py) с `--include-data-loads`
и `--include-terminator-store`. Сканер сборки ограничен прямолинейными участками.
Совпадение байтов и близость вызова требуют подтверждения фактически переданного объекта.

## Остаток и приоритеты

- Среди ключей, найденных только по сборке с несколькими записями и NUL, у **257** непокрытых
  ключей (**280 мест**) ближайший прямой вызов ведёт к `graphicst::addst`, у **25** —
  к `add_paragraph`. Группировать места по типу буфера, последовательности записей и способу
  передачи объекта. Эти числа задают выборку для анализа, фактический прирост зависит от формы.
- В отчёте по длинным литералам группа `lea rcx` перед `_M_mutate` содержит **853 позиции
  литералов**, для **658** видна только эта группа. Проверять целиком ёмкость, оба пути
  копирования и финализацию. Общий хвост сам по себе не определяет форму патча.
- Перед следующей детализацией `_M_mutate` исправить вызов `classify` в
  [analyze_elf_mutate.py](scripts/analyze_elf_mutate.py). На текущей копии с `.dftr` скрипт
  завершился с `TypeError`, поскольку передаёт описание одной секции вместо карты секций.
