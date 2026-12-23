export async function monthlyFee(wallets: Wallet[]) {
  for (const wallet of wallets) {
    // ruleid: nexus-balance-lost-update
    wallet.balance -= FEE;
    // ruleid: nexus-balance-lost-update
    await prisma.wallet.update({ where: { id: wallet.id }, data: { balance: wallet.balance - FEE } });
    // ruleid: nexus-balance-lost-update
    await Wallet.update({ walletBalance: wallet.walletBalance + BONUS }, { where: { id: wallet.id } });
    // ok: nexus-balance-lost-update
    await prisma.wallet.update({ where: { id: wallet.id }, data: { balance: { decrement: FEE } } });
    // ok: nexus-balance-lost-update
    stats.count += 1;
  }
}

export async function move(from: string, to: string, cents: number) {
  await prisma.$transaction(async (tx) => {
    // ok: nexus-write-outside-transaction
    await tx.wallet.update({ where: { id: from }, data: { balance: { decrement: cents } } });
    // ruleid: nexus-write-outside-transaction
    await prisma.wallet.update({ where: { id: to }, data: { balance: { increment: cents } } });
    // ok: nexus-write-outside-transaction
    await prisma.wallet.findUnique({ where: { id: to } });
  });
  await db.transaction(async (tx) => {
    // ok: nexus-write-outside-transaction
    await tx.insert(entries).values({ from, to, cents });
    // ruleid: nexus-write-outside-transaction
    await db.insert(entries).values({ from, to, cents });
  });
}

export async function POST(request: Request) {
  const { orderId, amount } = await request.json();
  const order = await prisma.order.findUnique({ where: { id: orderId } });
  await stripe.paymentIntents.create({
    // ruleid: nexus-client-amount-to-payment
    amount: Math.round(amount * 100), currency: 'eur',
  }, { idempotencyKey: orderId });
  // ruleid: nexus-payment-without-idempotency-key
  await stripe.refunds.create({ payment_intent: order.intent });
  // ok: nexus-payment-without-idempotency-key
  await stripe.customers.create({ email: order.email });
  // ok: nexus-client-amount-to-payment
  await stripe.paymentIntents.create({ amount: order.cents, currency: 'eur' }, { idempotencyKey: order.id });
  // ruleid: nexus-money-as-float
  const price = parseFloat(form.price);
  // ok: nexus-money-as-float
  const width = parseFloat(form.width);
}

export const Account = sequelize.define('Account', {
  // ruleid: nexus-money-as-float
  balance: { type: DataTypes.DOUBLE, allowNull: false },
  // ok: nexus-money-as-float
  reserved_balance: DataTypes.DECIMAL(12, 2),
  // ok: nexus-money-as-float
  rating: DataTypes.FLOAT,
});
