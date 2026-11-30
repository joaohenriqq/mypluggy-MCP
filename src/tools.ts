import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { log } from './log.js';
import type { FinanceService } from './pluggy.js';

const isoDate = z.string().regex(/^\d{4}-\d{2}-\d{2}$/, 'Use o formato YYYY-MM-DD');
const period = {
  de: isoDate.describe('Data inicial (YYYY-MM-DD), inclusiva'),
  ate: isoDate.describe('Data final (YYYY-MM-DD), inclusiva'),
  conta_id: z.string().optional().describe('Id de uma conta (veja listar_contas). Sem ele, usa todas.'),
};
const readOnly = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

type Extra = { authInfo?: { clientId?: string } };

// Auditoria: quem (client OAuth), qual tool, quais filtros e quantos registros. Nunca valores bancários.
function auditArgs(args: Record<string, unknown> | undefined): string {
  if (!args) return '';
  const safe = ['de', 'ate', 'conta_id', 'limite', 'quantidade'];
  return safe.filter((k) => args[k] !== undefined).map((k) => `${k}=${String(args[k]).slice(0, 64)}`).join(' ');
}

function countRows(data: unknown): number | string {
  if (Array.isArray(data)) return data.length;
  if (data && typeof data === 'object') {
    for (const v of Object.values(data)) if (Array.isArray(v)) return v.length;
  }
  return '-';
}

async function run(name: string, fn: () => Promise<unknown>, extra?: Extra, args?: Record<string, unknown>) {
  const started = Date.now();
  const who = extra?.authInfo?.clientId ?? 'desconhecido';
  try {
    const data = await fn();
    log.info(`audit tool=${name} client=${who} ${auditArgs(args)} linhas=${countRows(data)} ok ${Date.now() - started}ms`);
    return { content: [{ type: 'text' as const, text: JSON.stringify(data) }] };
  } catch (err) {
    log.error(`audit tool=${name} client=${who} ${auditArgs(args)} falhou ${Date.now() - started}ms`, err);
    const message = err instanceof Error ? err.message : 'erro desconhecido';
    return { isError: true, content: [{ type: 'text' as const, text: `Falha ao consultar o Pluggy: ${message}` }] };
  }
}

export function createMcpServer(finance: FinanceService): McpServer {
  const server = new McpServer({ name: 'mypluggy-mcp', version: '1.0.0' });

  server.registerTool(
    'listar_contas',
    {
      title: 'Listar contas',
      description: 'Contas bancárias e cartões de crédito conectados, com saldo atual, limite e datas da fatura.',
      annotations: readOnly,
    },
    (extra) => run('listar_contas', () => finance.listarContas(), extra),
  );

  server.registerTool(
    'listar_transacoes',
    {
      title: 'Listar transações',
      description: 'Transações no período, da mais recente para a mais antiga. Valor negativo = saída, positivo = entrada.',
      inputSchema: { ...period, limite: z.number().int().min(1).max(1000).default(200).describe('Máximo de transações retornadas') },
      annotations: readOnly,
    },
    (args, extra) => run('listar_transacoes', () => finance.listarTransacoes({ de: args.de, ate: args.ate, contaId: args.conta_id }, args.limite), extra, args),
  );

  server.registerTool(
    'resumo_por_categoria',
    {
      title: 'Resumo de gastos por categoria',
      description: 'Total de gastos agrupado por categoria no período, com percentual. Ignora transferências entre contas próprias e pagamento de fatura.',
      inputSchema: period,
      annotations: readOnly,
    },
    (args, extra) => run('resumo_por_categoria', () => finance.resumoPorCategoria({ de: args.de, ate: args.ate, contaId: args.conta_id }), extra, args),
  );

  server.registerTool(
    'listar_faturas_cartao',
    {
      title: 'Listar faturas de cartão',
      description: 'Fatura aberta (fechamento, vencimento, mínimo) e últimas faturas fechadas de cada cartão de crédito.',
      inputSchema: {
        conta_id: z.string().optional().describe('Id do cartão (veja listar_contas). Sem ele, usa todos.'),
        quantidade: z.number().int().min(1).max(24).default(6).describe('Quantas faturas fechadas retornar por cartão'),
      },
      annotations: readOnly,
    },
    (args, extra) => run('listar_faturas_cartao', () => finance.listarFaturasCartao(args.conta_id, args.quantidade), extra, args),
  );

  server.registerTool(
    'listar_investimentos',
    {
      title: 'Listar investimentos',
      description: 'Posição atual dos investimentos (saldo, valor aplicado, rendimento, taxa e vencimento), quando o banco disponibiliza.',
      annotations: readOnly,
    },
    (extra) => run('listar_investimentos', () => finance.listarInvestimentos(), extra),
  );

  return server;
}
