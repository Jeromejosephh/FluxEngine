"use client";

import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { api } from "@/src/api";
import { LoadingSpinner } from "@/components/LoadingSpinner";
import { showToast } from "@/components/Toast";

interface Column { name: string; type: string; }
interface Table {
  id: number; name: string; description: string;
  schema_definition: { columns: Column[] }; created_at: string;
}
interface TableData { rows: Record<string, unknown>[]; count: number; }
interface InboundWebhook {
  id: number; table_id: number; token: string; is_enabled: boolean;
  description: string | null; trigger_workflow_id: number | null;
  last_triggered_at: string | null;
}

const COLUMN_TYPES = ["VARCHAR", "INTEGER", "FLOAT", "BOOLEAN", "DATE", "TIMESTAMP"];

const inputCls = "bg-[#3c3c3c] border border-[#3e3e42] rounded px-3 py-2 text-sm text-[#d4d4d4] focus:outline-none focus:border-[#007acc] placeholder-[#858585] w-full";
const btnPrimary = "bg-[#007acc] text-white rounded px-3 py-2 text-sm font-medium hover:bg-[#0069ac] disabled:opacity-50 transition-colors";
const btnSecondary = "border border-[#3e3e42] rounded px-3 py-2 text-sm text-[#d4d4d4] hover:bg-[#37373d] transition-colors";

export default function TablesPage() {
  const qc = useQueryClient();
  const [selectedTable, setSelectedTable] = useState<Table | null>(null);

  // Create table
  const [showCreate, setShowCreate] = useState(false);
  const [newTableName, setNewTableName] = useState("");
  const [newTableDesc, setNewTableDesc] = useState("");
  const [columns, setColumns] = useState<Column[]>([{ name: "", type: "VARCHAR" }]);
  const [createError, setCreateError] = useState("");

  // Edit table
  const [showEditTable, setShowEditTable] = useState(false);
  const [editTableName, setEditTableName] = useState("");
  const [editTableDesc, setEditTableDesc] = useState("");

  // Inbound webhook
  const [showWebhook, setShowWebhook] = useState(false);
  const [copied, setCopied] = useState(false);
  const [formCopied, setFormCopied] = useState(false);

  // Add row
  const [showAddRow, setShowAddRow] = useState(false);
  const [newRow, setNewRow] = useState<Record<string, string>>({});

  // Edit row
  const [editingRow, setEditingRow] = useState<Record<string, unknown> | null>(null);
  const [editRowData, setEditRowData] = useState<Record<string, string>>({});

  const { data: tables = [], isLoading, isError } = useQuery<Table[]>({
    queryKey: ["tables"],
    queryFn: () => api.get("/api/tables/"),
  });

  const { data: tableData } = useQuery<TableData>({
    queryKey: ["tableData", selectedTable?.id],
    queryFn: () => api.get(`/api/tables/${selectedTable!.id}/data/`),
    enabled: !!selectedTable,
  });

  const createTable = useMutation({
    mutationFn: () =>
      api.post("/api/tables/", {
        name: newTableName,
        description: newTableDesc,
        schema_definition: { columns: columns.filter((c) => c.name) },
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["tables"] });
      setShowCreate(false);
      setNewTableName(""); setNewTableDesc("");
      setColumns([{ name: "", type: "VARCHAR" }]);
      setCreateError("");
      showToast("Table created");
    },
    onError: (e: Error) => setCreateError(e.message),
  });

  const editTable = useMutation({
    mutationFn: () =>
      api.put(`/api/tables/${selectedTable!.id}/`, { name: editTableName, description: editTableDesc }),
    onSuccess: (updated: unknown) => {
      qc.invalidateQueries({ queryKey: ["tables"] });
      setSelectedTable(updated as Table);
      setShowEditTable(false);
      showToast("Table updated");
    },
    onError: (e: Error) => showToast(e.message, "error"),
  });

  const deleteTable = useMutation({
    mutationFn: (id: number) => api.delete(`/api/tables/${id}/`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["tables"] });
      setSelectedTable(null);
      showToast("Table deleted");
    },
    onError: (e: Error) => showToast(e.message, "error"),
  });

  const addRow = useMutation({
    mutationFn: () => api.post(`/api/tables/${selectedTable!.id}/data/`, { rows: [newRow] }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["tableData", selectedTable?.id] });
      setNewRow({}); setShowAddRow(false);
    },
  });

  const updateRow = useMutation({
    mutationFn: (rowId: number) =>
      api.put(`/api/tables/${selectedTable!.id}/data/${rowId}/`, { data: editRowData }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["tableData", selectedTable?.id] });
      setEditingRow(null); setEditRowData({});
    },
  });

  const deleteRow = useMutation({
    mutationFn: (rowId: number) => api.delete(`/api/tables/${selectedTable!.id}/data/${rowId}/`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["tableData", selectedTable?.id] });
    },
  });

  const { data: webhook, refetch: refetchWebhook } = useQuery<InboundWebhook>({
    queryKey: ["webhook", selectedTable?.id],
    queryFn: () => api.get(`/api/webhooks/tables/${selectedTable!.id}/`),
    enabled: !!selectedTable,
    retry: false,
  });

  const FRONTEND_BASE = typeof window !== "undefined" ? window.location.origin : "";
  const formUrl = webhook ? `${FRONTEND_BASE}/form/${webhook.token}` : null;

  const createWebhook = useMutation({
    mutationFn: () => api.post(`/api/webhooks/tables/${selectedTable!.id}/`, {}),
    onSuccess: () => refetchWebhook(),
  });

  const deleteWebhook = useMutation({
    mutationFn: () => api.delete(`/api/webhooks/tables/${selectedTable!.id}/`),
    onSuccess: () => refetchWebhook(),
  });

  const rotateToken = useMutation({
    mutationFn: () => api.post(`/api/webhooks/tables/${selectedTable!.id}/rotate/`, {}),
    onSuccess: () => refetchWebhook(),
  });

  const webhookUrl = webhook
    ? `${process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"}/webhooks/inbound/${webhook.token}`
    : null;

  const [importMsg, setImportMsg] = useState("");
  async function handleCsvImport(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file || !selectedTable) return;
    e.target.value = "";
    const token = localStorage.getItem("token");
    const form = new FormData();
    form.append("file", file);
    try {
      const res = await fetch(
        `${process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000"}/api/tables/${selectedTable.id}/import`,
        { method: "POST", headers: { Authorization: `Bearer ${token}` }, body: form }
      );
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Import failed");
      setImportMsg(`Imported ${data.inserted} row${data.inserted !== 1 ? "s" : ""}`);
      qc.invalidateQueries({ queryKey: ["tableData", selectedTable.id] });
    } catch (err) {
      setImportMsg(err instanceof Error ? err.message : "Import failed");
    }
    setTimeout(() => setImportMsg(""), 4000);
  }

  const cols = selectedTable?.schema_definition?.columns ?? [];
  const rows = tableData?.rows ?? [];

  if (isLoading) return <LoadingSpinner />;
  if (isError) return <p className="text-sm text-[#f14c4c]">Failed to load tables.</p>;

  return (
    <div className="flex gap-6 h-full">
      {/* Table list */}
      <div className="w-48 shrink-0">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-xs font-medium text-[#858585] uppercase tracking-wider">Tables</h2>
          <button onClick={() => setShowCreate(true)} className="text-xs text-[#007acc] hover:text-[#4db8ff]">+ New</button>
        </div>
        <div className="flex flex-col gap-0.5">
          {tables.map((t) => (
            <button
              key={t.id}
              onClick={() => setSelectedTable(t)}
              className={`text-left px-3 py-1.5 rounded text-sm truncate transition-colors ${
                selectedTable?.id === t.id
                  ? "bg-[#37373d] text-[#d4d4d4] border-l-2 border-[#007acc]"
                  : "text-[#858585] hover:text-[#d4d4d4] hover:bg-[#2a2d2e]"
              }`}
            >
              {t.name}
            </button>
          ))}
          {tables.length === 0 && <p className="text-xs text-[#858585] px-1">No tables yet</p>}
        </div>
      </div>

      {/* Table content */}
      <div className="flex-1 min-w-0">
        {!selectedTable ? (
          <div className="flex items-center justify-center h-64 text-[#858585] text-sm">
            Select a table or create one
          </div>
        ) : (
          <div>
            <div className="flex items-center justify-between mb-4">
              <div>
                <h1 className="text-base font-semibold text-[#d4d4d4]">{selectedTable.name}</h1>
                {selectedTable.description && (
                  <p className="text-xs text-[#858585] mt-0.5">{selectedTable.description}</p>
                )}
              </div>
              <div className="flex gap-2 items-center">
                {importMsg && <span className="text-xs text-[#4ec9b0]">{importMsg}</span>}
                <button onClick={() => setShowAddRow(true)} className={btnPrimary}>+ Add row</button>
                <label className={btnSecondary + " cursor-pointer"}>
                  Import CSV
                  <input type="file" accept=".csv" className="hidden" onChange={handleCsvImport} />
                </label>
                <button onClick={() => setShowWebhook(true)} className={btnSecondary}>Webhook</button>
                <button
                  onClick={() => {
                    setEditTableName(selectedTable.name);
                    setEditTableDesc(selectedTable.description ?? "");
                    setShowEditTable(true);
                  }}
                  className={btnSecondary}
                >
                  Edit
                </button>
                <button
                  onClick={() => deleteTable.mutate(selectedTable.id)}
                  className="text-sm text-[#f14c4c] hover:text-red-400 px-3 py-2"
                >
                  Delete
                </button>
              </div>
            </div>

            <div className="border border-[#3e3e42] rounded overflow-auto">
              <table className="w-full text-sm">
                <thead className="bg-[#2d2d2d] border-b border-[#3e3e42]">
                  <tr>
                    <th className="text-left px-3 py-2 text-[#858585] font-medium w-10">#</th>
                    {cols.map((c) => (
                      <th key={c.name} className="text-left px-3 py-2 text-[#858585] font-medium">
                        {c.name}
                        <span className="ml-1 text-xs text-[#4e4e4e]">{c.type}</span>
                      </th>
                    ))}
                    <th className="text-left px-3 py-2 text-[#858585] font-medium w-20">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row, i) => (
                    <tr key={i} className="border-t border-[#3e3e42] hover:bg-[#2a2d2e]">
                      <td className="px-3 py-2 text-[#4e4e4e]">{i + 1}</td>
                      {cols.map((c) => (
                        <td key={c.name} className="px-3 py-2 text-[#d4d4d4]">
                          {(c.type === "DATE" || c.type === "TIMESTAMP") && row[c.name]
                            ? String(row[c.name]).split("T")[0].split("-").reverse().join("-")
                            : String(row[c.name] ?? "")}
                        </td>
                      ))}
                      <td className="px-3 py-2">
                        <div className="flex gap-2">
                          <button
                            onClick={() => {
                              setEditingRow(row);
                              const init: Record<string, string> = {};
                              cols.forEach((c) => { init[c.name] = String(row[c.name] ?? ""); });
                              setEditRowData(init);
                            }}
                            className="text-xs text-[#007acc] hover:text-[#4db8ff]"
                          >
                            Edit
                          </button>
                          <button
                            onClick={() => deleteRow.mutate(row._row_id as number)}
                            className="text-xs text-[#f14c4c] hover:text-red-400"
                          >
                            Del
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                  {rows.length === 0 && (
                    <tr>
                      <td colSpan={cols.length + 2} className="px-3 py-8 text-center text-[#858585]">
                        No rows yet
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-[#858585] mt-2">{tableData?.count ?? 0} rows</p>
            {formUrl && (
              <div className="mt-3 flex items-center gap-2">
                <span className="text-xs text-[#858585] shrink-0">Form URL</span>
                <input readOnly value={formUrl} className="flex-1 min-w-0 bg-[#1e1e1e] border border-[#3e3e42] rounded px-3 py-1.5 text-xs text-[#4ec9b0] font-mono focus:outline-none" />
                <button
                  onClick={() => { navigator.clipboard.writeText(formUrl); setFormCopied(true); setTimeout(() => setFormCopied(false), 2000); }}
                  className={btnSecondary + " shrink-0 text-xs py-1.5"}
                >
                  {formCopied ? "Copied!" : "Copy"}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Create table modal */}
      {showCreate && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[#252526] border border-[#3e3e42] rounded-lg p-6 w-full max-w-md">
            <h2 className="font-semibold text-[#d4d4d4] mb-4">New table</h2>
            <div className="flex flex-col gap-3">
              <input placeholder="Table name" value={newTableName} onChange={(e) => setNewTableName(e.target.value)} className={inputCls} />
              <input placeholder="Description (optional)" value={newTableDesc} onChange={(e) => setNewTableDesc(e.target.value)} className={inputCls} />
              <div>
                <p className="text-xs text-[#858585] uppercase tracking-wide mb-2">Columns</p>
                <div className="flex flex-col gap-2">
                  {columns.map((col, i) => (
                    <div key={i} className="flex gap-2">
                      <input
                        placeholder="Column name"
                        value={col.name}
                        onChange={(e) => {
                          const updated = [...columns];
                          updated[i] = { ...updated[i], name: e.target.value };
                          setColumns(updated);
                        }}
                        className={inputCls}
                      />
                      <select
                        value={col.type}
                        onChange={(e) => {
                          const updated = [...columns];
                          updated[i] = { ...updated[i], type: e.target.value };
                          setColumns(updated);
                        }}
                        className="bg-[#3c3c3c] border border-[#3e3e42] rounded px-2 py-2 text-sm text-[#d4d4d4] focus:outline-none focus:border-[#007acc]"
                      >
                        {COLUMN_TYPES.map((t) => <option key={t}>{t}</option>)}
                      </select>
                      {columns.length > 1 && (
                        <button onClick={() => setColumns(columns.filter((_, j) => j !== i))} className="text-[#858585] hover:text-[#f14c4c] text-sm">✕</button>
                      )}
                    </div>
                  ))}
                  <button onClick={() => setColumns([...columns, { name: "", type: "VARCHAR" }])} className="text-sm text-[#007acc] hover:text-[#4db8ff] text-left">
                    + Add column
                  </button>
                </div>
              </div>
              {createError && <p className="text-sm text-[#f14c4c]">{createError}</p>}
              <div className="flex gap-2 pt-2">
                <button onClick={() => createTable.mutate()} disabled={!newTableName || createTable.isPending} className={`flex-1 ${btnPrimary}`}>
                  {createTable.isPending ? "Creating..." : "Create"}
                </button>
                <button onClick={() => setShowCreate(false)} className={`flex-1 ${btnSecondary}`}>Cancel</button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Edit table modal */}
      {showEditTable && selectedTable && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[#252526] border border-[#3e3e42] rounded-lg p-6 w-full max-w-sm">
            <h2 className="font-semibold text-[#d4d4d4] mb-4">Edit table</h2>
            <div className="flex flex-col gap-3">
              <input placeholder="Table name" value={editTableName} onChange={(e) => setEditTableName(e.target.value)} className={inputCls} />
              <input placeholder="Description (optional)" value={editTableDesc} onChange={(e) => setEditTableDesc(e.target.value)} className={inputCls} />
              <div className="flex gap-2 pt-2">
                <button onClick={() => editTable.mutate()} disabled={!editTableName || editTable.isPending} className={`flex-1 ${btnPrimary}`}>Save</button>
                <button onClick={() => setShowEditTable(false)} className={`flex-1 ${btnSecondary}`}>Cancel</button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Add row modal */}
      {showAddRow && selectedTable && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[#252526] border border-[#3e3e42] rounded-lg p-6 w-full max-w-md">
            <h2 className="font-semibold text-[#d4d4d4] mb-4">Add row</h2>
            <div className="flex flex-col gap-3">
              {cols.map((col) => (
                <div key={col.name} className="flex flex-col gap-1.5">
                  <label className="text-xs text-[#858585] uppercase tracking-wide">{col.name}</label>
                  <input
                    placeholder={col.type}
                    value={newRow[col.name] ?? ""}
                    onChange={(e) => setNewRow({ ...newRow, [col.name]: e.target.value })}
                    className={inputCls}
                  />
                </div>
              ))}
              <div className="flex gap-2 pt-2">
                <button onClick={() => addRow.mutate()} disabled={addRow.isPending} className={`flex-1 ${btnPrimary}`}>
                  {addRow.isPending ? "Adding..." : "Add row"}
                </button>
                <button onClick={() => setShowAddRow(false)} className={`flex-1 ${btnSecondary}`}>Cancel</button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Inbound webhook modal */}
      {showWebhook && selectedTable && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[#252526] border border-[#3e3e42] rounded-lg p-6 w-full max-w-lg">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-semibold text-[#d4d4d4]">Inbound webhook</h2>
              <button onClick={() => setShowWebhook(false)} className="text-[#858585] hover:text-[#d4d4d4] text-sm">✕</button>
            </div>
            {!webhook ? (
              <div className="flex flex-col gap-3">
                <p className="text-sm text-[#858585]">No webhook yet. Generate a URL to let external services push data into this table.</p>
                <button
                  onClick={() => createWebhook.mutate()}
                  disabled={createWebhook.isPending}
                  className={btnPrimary}
                >
                  {createWebhook.isPending ? "Generating..." : "Generate webhook URL"}
                </button>
              </div>
            ) : (
              <div className="flex flex-col gap-4">
                <div>
                  <p className="text-xs text-[#858585] uppercase tracking-wide mb-1.5">Webhook URL</p>
                  <div className="flex gap-2">
                    <input
                      readOnly
                      value={webhookUrl ?? ""}
                      className="flex-1 bg-[#1e1e1e] border border-[#3e3e42] rounded px-3 py-2 text-xs text-[#4ec9b0] font-mono focus:outline-none"
                    />
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(webhookUrl ?? "");
                        setCopied(true);
                        setTimeout(() => setCopied(false), 2000);
                      }}
                      className={btnSecondary}
                    >
                      {copied ? "Copied!" : "Copy"}
                    </button>
                  </div>
                </div>
                <div className="text-xs text-[#858585] bg-[#2d2d2d] rounded p-3">
                  <p className="mb-1">POST JSON to this URL - no auth required. Example:</p>
                  <pre className="font-mono text-[#858585] whitespace-pre-wrap">{`curl -X POST "${webhookUrl}" \\
  -H "Content-Type: application/json" \\
  -d '{"${cols[0]?.name ?? "field"}": "value"}'`}</pre>
                </div>
                {webhook.last_triggered_at && (
                  <p className="text-xs text-[#858585]">Last received: {new Date(webhook.last_triggered_at).toLocaleString()}</p>
                )}
                <div className="flex gap-2 pt-1">
                  <button
                    onClick={() => rotateToken.mutate()}
                    disabled={rotateToken.isPending}
                    className={btnSecondary}
                  >
                    {rotateToken.isPending ? "Rotating..." : "Rotate token"}
                  </button>
                  <button
                    onClick={() => deleteWebhook.mutate()}
                    disabled={deleteWebhook.isPending}
                    className="text-sm text-[#f14c4c] hover:text-red-400 px-3 py-2"
                  >
                    Delete webhook
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Edit row modal */}
      {editingRow && selectedTable && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[#252526] border border-[#3e3e42] rounded-lg p-6 w-full max-w-md">
            <h2 className="font-semibold text-[#d4d4d4] mb-4">Edit row</h2>
            <div className="flex flex-col gap-3">
              {cols.map((col) => (
                <div key={col.name} className="flex flex-col gap-1.5">
                  <label className="text-xs text-[#858585] uppercase tracking-wide">{col.name}</label>
                  <input
                    value={editRowData[col.name] ?? ""}
                    onChange={(e) => setEditRowData({ ...editRowData, [col.name]: e.target.value })}
                    className={inputCls}
                  />
                </div>
              ))}
              <div className="flex gap-2 pt-2">
                <button
                  onClick={() => updateRow.mutate(editingRow._row_id as number)}
                  disabled={updateRow.isPending}
                  className={`flex-1 ${btnPrimary}`}
                >
                  {updateRow.isPending ? "Saving..." : "Save"}
                </button>
                <button onClick={() => setEditingRow(null)} className={`flex-1 ${btnSecondary}`}>Cancel</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
