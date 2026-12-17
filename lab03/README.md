# Лабораторна робота №3. Невидимі дані у власних файлах

Власна реалізація LSB-стеганографії (`stego.py`) без бібліотек стеганографії.

## Можливості
- `hide_message()` / `extract_message()` – приховування тексту в молодших бітах каналів R, G, B (1 або 2 біти на канал);
- маркер початку `LSB1` + довжина повідомлення в заголовку;
- шифрування тексту перед приховуванням (XOR з потоком SHA-256 від пароля);
- покроковий вивід: текст → байти → біти → зміна пікселів;
- аналіз змін: розмір файлу, змінені пікселі по каналах, PSNR, карта відмінностей, площина молодших бітів;
- виявлення вкладень атакою χ²;
- читання та очищення EXIF.

## Встановлення
```bash
pip install pillow numpy scipy
```

## Використання
```bash
python stego.py hide images/cover.png stego.png "Текст" [--password P] [--bits 1]
python stego.py extract stego.png [--password P]
python stego.py analyze images/cover.png stego.png      # + diff.png
python stego.py detect image.png
python stego.py exif photo.jpg --clean clean.jpg
python stego.py demo                                     # повна демонстрація
```

Контейнер зберігається у PNG: JPEG стискає з втратами і руйнує молодші біти.

## Структура
```
lab03/
├── stego.py
├── demo.py
├── demo_output.txt
├── images/        # власне фото та зображення з відкритих джерел
├── results/       # стегоконтейнери, карти відмінностей, площини LSB
└── screenshots/
```
