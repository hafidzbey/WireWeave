import type { AuthUser, WorkflowRecord } from './shared/types';

// Frontend-only demo access. This is not a real credential and grants no
// server access; it only lets visitors explore the UI with sample data
// when the API is unreachable.
export const DEMO_EMAIL = 'demo@wireweave.local';
export const DEMO_PASSWORD = 'demo1234';
export const DEMO_TOKEN = 'demo-frontend-only';
export const DEMO_USER: AuthUser = {
  id: 'demo',
  email: DEMO_EMAIL,
  name: 'Demo User',
  role: 'demo',
};

export function isDemoToken(token: string | null): boolean {
  return token === DEMO_TOKEN;
}

export function buildDemoWorkflows(): WorkflowRecord[] {
  const now = new Date().toISOString();
  return [
    {
      id: 'demo-workflow',
      userId: 'demo',
      name: 'Demo: Generate Weather Report (sample data)',
      description:
        'Demo sample workflow: SQL weather telemetry, REST forecast, JavaScript transform, alert routing, and PDF export.',
      triggerType: 'manual',
      triggerConfig: {
        cronExpression: '0 */6 * * *',
        timezone: 'UTC',
        chatWelcomeMessage: 'Demo mode — ask about the sample Toronto weather workflow.',
        manualPayloadJson: JSON.stringify({ location: 'Toronto', demo: true }, null, 2),
      },
      nodes: [
        {
          id: 'start',
          kind: 'start',
          subtype: 'start',
          title: 'Start',
          description: 'Demo entry point (sample data)',
          x: 56,
          y: 222,
          inputs: [],
          config: {},
        },
        {
          id: 'sql_weather',
          kind: 'sql',
          subtype: 'select',
          title: 'Get Weather Data',
          description: 'Demo sample query',
          x: 248,
          y: 162,
          inputs: [
            {
              id: 'inp_hist_temp',
              name: 'latestHistoricalTemp',
              type: 'Number[]',
              defaultValue: '[14.2, 15.8, 13.5]',
            },
          ],
          config: {
            connectionName: 'Northwinds DB (demo)',
            query:
              "SELECT date, temperature, condition, humidity\nFROM weather_data\nWHERE location = 'Toronto'\nORDER BY date DESC LIMIT 7;",
            loop: false,
            lock: false,
            cacheEnabled: true,
            cacheTtl: 300,
          },
        },
        {
          id: 'rest_weather',
          kind: 'rest',
          subtype: 'rest',
          title: 'REST',
          description: 'Demo: current weather conditions request.',
          x: 540,
          y: 176,
          inputs: [],
          config: {
            method: 'GET',
            url: 'https://api.open-meteo.com/v1/forecast?latitude=43.6532&longitude=-79.3832&current=temperature_2m,relative_humidity_2m,wind_speed_10m',
            headers: { Accept: 'application/json' },
            loop: false,
            lock: false,
            cacheEnabled: false,
            cacheTtl: 60,
          },
        },
        {
          id: 'js_process',
          kind: 'javascript',
          subtype: 'javascript',
          title: 'JavaScript',
          description: 'Demo transform of sample weather telemetry.',
          x: 806,
          y: 146,
          inputs: [],
          config: {
            code: 'function processWeatherData(input, nodes) {\n  return { location: "Toronto", demo: true };\n}',
            loop: false,
            lock: false,
            cacheEnabled: false,
            cacheTtl: 60,
          },
        },
        {
          id: 'alert_severe',
          kind: 'alert',
          subtype: 'alert',
          title: 'Alert',
          description: 'Demo severe-weather alert routing.',
          x: 806,
          y: 342,
          inputs: [],
          config: {
            alertTitle: 'Severe Weather Conditions Detected (demo)',
            alertCondition: '(nodes.rest_weather?.data?.current?.wind_speed_10m || 0) > 45',
            severity: 'warning',
            loop: false,
            lock: false,
          },
        },
        {
          id: 'export_pdf',
          kind: 'pdf',
          subtype: 'export_pdf',
          title: 'Export to PDF',
          description: 'Demo PDF report export.',
          x: 1094,
          y: 186,
          inputs: [],
          config: {
            pdfTitle: 'Toronto Weather Intelligence Report (demo)',
            pdfTemplate: 'weather_summary',
            loop: false,
            lock: false,
          },
        },
      ],
      edges: [
        { id: 'e_start_sql', source: 'start', target: 'sql_weather', badgeText: '0', branch: 0 },
        { id: 'e_sql_rest', source: 'sql_weather', target: 'rest_weather', badgeText: '2', branch: 2 },
        { id: 'e_rest_js', source: 'rest_weather', target: 'js_process', badgeText: '1', branch: 1 },
        { id: 'e_rest_alert', source: 'rest_weather', target: 'alert_severe', badgeText: '2', branch: 2 },
        { id: 'e_js_pdf', source: 'js_process', target: 'export_pdf', badgeText: '1', branch: 1 },
      ],
      isActive: true,
      createdAt: now,
      updatedAt: now,
    },
  ];
}
