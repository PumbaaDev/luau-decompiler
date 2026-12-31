// Layered layout in its own worker, spawned only when a CFG is first shown.
// In a worker scope elk-worker installs its own onmessage dispatcher and speaks
// the elk-api protocol ({id, cmd} -> {id, data | error}), so importing it is the
// whole job. (elk.bundled.js does not work when loaded inside a worker.)
// The watchdog lives in the main-thread controller: a busy worker cannot stop itself.
import 'elkjs/lib/elk-worker.min.js';
