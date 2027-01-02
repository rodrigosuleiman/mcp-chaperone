-- The data the demo's agent works on: a made-up shop. Every name, address and amount here is
-- invented; the e-mail addresses use a domain reserved for examples.
CREATE TABLE customers (
  id integer PRIMARY KEY,
  name text NOT NULL,
  email text NOT NULL UNIQUE,
  plan text NOT NULL CHECK (plan IN ('trial', 'basic', 'pro'))
);

CREATE TABLE orders (
  id integer PRIMARY KEY,
  customer_id integer NOT NULL REFERENCES customers (id) ON DELETE CASCADE,
  item text NOT NULL,
  amount_cents integer NOT NULL CHECK (amount_cents >= 0),
  placed_on date NOT NULL
);

INSERT INTO customers (id, name, email, plan) VALUES
  (1, 'Ada Example', 'ada@example.com', 'pro'),
  (2, 'Grace Sample', 'grace@example.com', 'basic'),
  (3, 'Linus Placeholder', 'linus@example.com', 'trial'),
  (4, 'Margaret Specimen', 'margaret@example.com', 'pro'),
  (5, 'Alan Mockup', 'alan@example.com', 'trial');

INSERT INTO orders (id, customer_id, item, amount_cents, placed_on) VALUES
  (101, 1, 'Mechanical keyboard', 12900, '2026-11-03'),
  (102, 1, 'Monitor arm', 8900, '2026-11-17'),
  (103, 2, 'USB-C dock', 15900, '2026-11-20'),
  (104, 4, 'Standing desk', 45900, '2026-12-01'),
  (105, 4, 'Desk lamp', 3900, '2026-12-02'),
  (106, 5, 'Webcam', 6900, '2026-12-09');
