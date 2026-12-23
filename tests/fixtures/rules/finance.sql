CREATE TABLE wallets (
  id uuid PRIMARY KEY,
  -- ruleid: nexus-money-float-column
  balance_eur DOUBLE PRECISION NOT NULL,
  -- ok: nexus-money-float-column
  balance_cents bigint NOT NULL
);
