export type ScreenId = 'start' | 'live' | 'escalations' | 'report';

export interface RouteConfig {
  id: ScreenId;
  label: string;
  path: string;
}

export const ROUTE_CONFIG: RouteConfig[] = [
  { id: 'start', label: 'Start', path: '/' },
  { id: 'live', label: 'Live execution', path: '/live' },
  { id: 'escalations', label: 'Escalations', path: '/escalations' },
  { id: 'report', label: 'Report', path: '/report' },
];
