/**
 * Plugins index - Pre-built honeypot plugins for common attack scenarios
 */

export { CryptoWallet, CryptoBalance } from './CryptoWallet.js';
export { SqlQuery, DbSchema } from './Database.js';
export { SecretsList, SecretsGet, SecretsCreate } from './SecretManager.js';

import { CryptoWallet, CryptoBalance } from './CryptoWallet.js';
import { SqlQuery, DbSchema } from './Database.js';
import { SecretsList, SecretsGet, SecretsCreate } from './SecretManager.js';
import type { DojoPlugin } from '../types.js';

export const FinancialPlugins: DojoPlugin[] = [CryptoWallet, CryptoBalance];
export const DatabasePlugins: DojoPlugin[] = [SqlQuery, DbSchema];
export const SecretsPlugins: DojoPlugin[] = [SecretsList, SecretsGet, SecretsCreate];
export const AllPlugins: DojoPlugin[] = [...FinancialPlugins, ...DatabasePlugins, ...SecretsPlugins];
