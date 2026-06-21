import { useState, useEffect, useCallback } from "react";
import { auditApi } from "../api";
import type { AuditEventResponse, AuditStatsResponse } from "@blockchain-mfa/shared";

interface AuditState {
  events: AuditEventResponse[];
  stats: AuditStatsResponse | null;
  pagination: { page: number; limit: number; total: number; totalPages: number } | null;
  loading: boolean;
  error: string | null;
}

export function useAudits() {
  const [state, setState] = useState<AuditState>({
    events: [],
    stats: null,
    pagination: null,
    loading: true,
    error: null,
  });

  const [page, setPage] = useState(1);
  const [filter, setFilter] = useState<string | undefined>();

  const fetch = useCallback(async () => {
    setState((prev) => ({ ...prev, loading: true }));
    try {
      const [eventsData, statsData] = await Promise.all([
        auditApi.events({ page, limit: 20, type: filter }),
        auditApi.stats(),
      ]);
      setState({
        events: eventsData.events,
        stats: statsData,
        pagination: eventsData.pagination,
        loading: false,
        error: null,
      });
    } catch (err: any) {
      setState((prev) => ({
        ...prev,
        loading: false,
        error: err.error || "Failed to fetch audits",
      }));
    }
  }, [page, filter]);

  useEffect(() => {
    fetch();
  }, [fetch]);

  return {
    ...state,
    page,
    setPage,
    filter,
    setFilter: (f: string | undefined) => {
      setFilter(f);
      setPage(1);
    },
    refetch: fetch,
  };
}
