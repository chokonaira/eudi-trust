import { after } from 'next/server';
import { LIST_TYPE } from 'eudi-trust';
import { OFFICIAL_JOURNAL, getStore, samples } from '../../../lib/trust';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

export interface StatusResponse {
  loadedAt: string;
  loadMs: number;
  lotl: { sequenceNumber: number; issued: string; nextUpdate: string | null } | null;
  trustRoot: { reference: string; url: string; signers: number };
  countries: Array<
    | { territory: string; ok: true; sequenceNumber: number; issued: string; nextUpdate: string | null; operator: string; services: number }
    | { territory: string; ok: false; code: string; message: string }
  >;
  services: number;
  samples: Array<{ territory: string; provider: string; pem: string }>;
}

export async function GET(): Promise<Response> {
  try {
    const { loaded, refresh } = await getStore();
    if (refresh) after(refresh);
    const { store } = loaded;
    const now = new Date();

    const byTerritory = new Map(store.lists.map((list) => [list.territory, list]));
    const failed = new Map(store.failures.map((f) => [f.territory, f]));
    const territories = new Set<string>();
    for (const pointer of store.lotl?.pointers ?? []) {
      if (pointer.territory && pointer.type !== LIST_TYPE.euListOfTheLists && pointer.territory !== 'EU') {
        territories.add(pointer.territory);
      }
    }
    for (const territory of [...byTerritory.keys(), ...failed.keys()]) territories.add(territory);

    const countries: StatusResponse['countries'] = [...territories].sort().map((territory) => {
      const list = byTerritory.get(territory);
      if (list) {
        const services = list.providers.reduce((n, p) => n + p.services.length, 0);
        return {
          territory,
          ok: true,
          sequenceNumber: list.sequenceNumber,
          issued: list.issued.toISOString(),
          nextUpdate: list.nextUpdate?.toISOString() ?? null,
          operator: list.operatorName,
          services,
        };
      }
      const failure = failed.get(territory);
      return { territory, ok: false, code: failure?.code ?? 'NOT_LOADED', message: failure?.message ?? 'Not loaded.' };
    });

    const body: StatusResponse = {
      loadedAt: loaded.loadedAt.toISOString(),
      loadMs: loaded.loadMs,
      lotl: store.lotl
        ? {
            sequenceNumber: store.lotl.sequenceNumber,
            issued: store.lotl.issued.toISOString(),
            nextUpdate: store.lotl.nextUpdate?.toISOString() ?? null,
          }
        : null,
      trustRoot: { reference: OFFICIAL_JOURNAL.reference, url: OFFICIAL_JOURNAL.url, signers: loaded.signers },
      countries,
      services: store.allServices().length,
      samples: samples(store, now),
    };
    return Response.json(body, { headers: { 'cache-control': 'no-store' } });
  } catch (error) {
    console.error('Loading the EU lists failed:', error instanceof Error ? error.message : error);
    return Response.json(
      { error: 'LISTS_UNAVAILABLE', message: 'The EU lists could not be loaded right now. Try again in a minute.' },
      { status: 503 },
    );
  }
}
