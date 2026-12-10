// Sincroniza docs/tasks.json con un proyecto de TaskFlow local (POST /api/projects/{id}/tasks/sync).
//
// Uso:
//   node tools/taskflow-sync.mjs                    -> manda todas las tareas
//   node tools/taskflow-sync.mjs IAM-03 en_progreso "nota opcional"
//                                                   -> actualiza el estado en tasks.json y sincroniza esa tarea
//   node tools/taskflow-sync.mjs --dry-run          -> imprime el payload sin mandar nada
//
// URL: TASKFLOW_URL (default http://localhost:5080). Key: tools/taskflow.local.json ({ "apiKey": "tf_..." },
// gitignoreado) o TASKFLOW_API_KEY. Proyecto: TASKFLOW_PROJECT o tools/taskflow.config.json. La key nunca se imprime.
// Estados: pendiente | en_progreso | bloqueado | hecho.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tasksFile = path.join(root, "docs", "tasks.json");
const configFile = path.join(root, "tools", "taskflow.config.json");
const COLUMN = { pendiente: "ToDo", en_progreso: "InProgress", hecho: "Done" };
const STATES = ["pendiente", "en_progreso", "bloqueado", "hecho"];

const args = process.argv.slice(2);
const dryRun = args.includes("--dry-run");
const [id, status, note] = args.filter((a) => a !== "--dry-run");

const data = JSON.parse(fs.readFileSync(tasksFile, "utf8"));
let selected = data.tasks;

if (id) {
  const task = data.tasks.find((t) => t.id === id);
  if (!task) fail(`No existe la tarea ${id}`);
  if (status) {
    if (!STATES.includes(status)) fail(`Estado inválido: ${status} (usar ${STATES.join(", ")})`);
    task.status = status;
    if (note !== undefined) task.notes = note;
    fs.writeFileSync(tasksFile, JSON.stringify(data, null, 2) + "\n");
  }
  selected = [task];
}

// La API reemplaza todos los campos de la tarea, así que siempre se manda la tarea completa.
// Sin labels: una API key no puede crear etiquetas; el agente va en la descripción.
const items = selected.map((t) => {
  const item = {
    externalKey: t.id,
    title: `${t.id} · ${t.title}`.slice(0, 200),
    description: `Fase ${t.phase} · agente: ${t.agent}`,
    isBlocked: t.status === "bloqueado",
    statusNote: t.notes ? String(t.notes).slice(0, 500) : null,
    dependsOn: t.deps ?? [],
    labels: [],
  };
  if (COLUMN[t.status]) item.status = COLUMN[t.status];
  return item;
});

if (dryRun) {
  console.log(JSON.stringify({ items }, null, 2));
  process.exit(0);
}

const url = (process.env.TASKFLOW_URL || "http://localhost:5080").trim().replace(/\/+$/, "");
// La key de este proyecto vive en tools/taskflow.local.json (gitignoreado); si no existe, se usa TASKFLOW_API_KEY.
const localFile = path.join(root, "tools", "taskflow.local.json");
const key = ((fs.existsSync(localFile) && JSON.parse(fs.readFileSync(localFile, "utf8")).apiKey) || process.env.TASKFLOW_API_KEY || "").trim();
let project = (process.env.TASKFLOW_PROJECT || "").trim();
if (!project && fs.existsSync(configFile)) project = JSON.parse(fs.readFileSync(configFile, "utf8")).projectId || "";
if (!url || !key || !project) fail("Faltan TASKFLOW_URL, TASKFLOW_API_KEY o el projectId (tools/taskflow.config.json)");

// Con dependencias entre tareas nuevas, primero se crean sin deps y después se mandan completas.
const batches = selected.length > 1 ? [items.map(({ dependsOn, ...rest }) => rest), items] : [items];
for (const batch of batches) {
  try {
    const res = await fetch(`${url}/api/projects/${encodeURIComponent(project)}/tasks/sync`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
      body: JSON.stringify({ items: batch }),
      signal: AbortSignal.timeout(8000),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) fail(`TaskFlow respondió ${res.status}: ${body.title || ""} ${JSON.stringify(body.items?.filter((i) => i.outcome === "Failed") ?? "")}`);
    const failed = (body.items || []).filter((i) => i.outcome === "Failed");
    if (failed.length) fail(`Fallaron: ${failed.map((i) => `${i.externalKey}: ${i.errorCode}`).join("; ")}`);
  } catch (e) {
    fail(e.name === "TimeoutError" ? "Timeout contra TaskFlow" : `Error de red: ${e.message}`);
  }
}
console.log(`TaskFlow OK: ${selected.map((t) => `${t.id}=${t.status}`).join(", ")}`);

function fail(msg) {
  console.error(msg);
  process.exit(1);
}
