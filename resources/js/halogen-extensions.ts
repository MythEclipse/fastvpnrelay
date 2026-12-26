import { registerHalogenPage } from '@halogenhq/core/registry';

registerHalogenPage('RelayDashboardPage', () => import('./halogen/pages/RelayDashboardPage'));
