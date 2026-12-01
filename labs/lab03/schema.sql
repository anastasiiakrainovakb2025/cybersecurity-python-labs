-- [ЗАХИСТ] Спільний початок: вмикаємо зовнішні ключі та починаємо транзакцію
PRAGMA foreign_keys = ON;
BEGIN TRANSACTION;

-- Таблиця категорій (cpu, memory, disk)
CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY CHECK (id > 0),
    name TEXT NOT NULL UNIQUE
        CHECK (length(trim(name)) BETWEEN 2 AND 40)
);

-- Таблиця записів: variant 10-12, value = відсотки 0..100
CREATE TABLE IF NOT EXISTS records (
    id INTEGER PRIMARY KEY CHECK (id > 0),
    code TEXT NOT NULL UNIQUE
        CHECK (length(trim(code)) BETWEEN 3 AND 40),
    title TEXT NOT NULL
        CHECK (length(trim(title)) BETWEEN 3 AND 120),
    category_id INTEGER NOT NULL
        CHECK (typeof(category_id) = 'integer' AND category_id > 0),
    value REAL NOT NULL
        CHECK (typeof(value) IN ('integer', 'real')
               AND value BETWEEN 0 AND 100),
    status TEXT NOT NULL
        CHECK (status IN ('new', 'in_progress', 'done')),
    -- [ЗАХИСТ] Зовнішній ключ: ON DELETE RESTRICT забороняє видаляти
    -- категорію, у якій є записи (зв'язок "один до багатьох")
    FOREIGN KEY (category_id) REFERENCES categories(id)
        ON DELETE RESTRICT
);

COMMIT;