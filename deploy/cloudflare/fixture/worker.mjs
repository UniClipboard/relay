// SPDX-License-Identifier: AGPL-3.0-only

export { default, CredentialDurableObject, MailboxDurableObject, QuotaAuthorityDurableObject } from "../src/index.ts";
import { AccountDurableObject as RelayAccount } from "../src/index.ts";

export class AccountDurableObject extends RelayAccount {
  fixtureBalance(monthStart) {
    const sql = this.ctx.storage.sql;
    const account = sql.exec("SELECT quota_bytes, used_bytes, month_start_ms FROM account_state").one();
    const used = account.month_start_ms === monthStart ? account.used_bytes : 0;
    const held = sql.exec(
      "SELECT COALESCE(SUM(bytes), 0) AS bytes FROM reservations WHERE month_start_ms = ? AND status = 'held'",
      monthStart
    ).one().bytes;
    const counts = Object.fromEntries(
      sql.exec("SELECT status, COUNT(*) AS count FROM reservations GROUP BY status")
        .toArray().map(({ status, count }) => [status, count])
    );
    return {
      month_start_ms: monthStart, quota_bytes: account.quota_bytes, used_bytes: used, held_bytes: held,
      available_bytes: Math.max(0, account.quota_bytes - used - held),
      reservations: { held: 0, pending: 0, settled: 0, released: 0, ...counts },
    };
  }
}
