import {getPlaybookById, planPlaybookExecution} from "./soar.ts";
const steps = planPlaybookExecution(getPlaybookById("contain-malicious-ip"),
  {ip:"192.0.2.1"}, {approved:false, dryRun:true});
console.log(JSON.stringify(steps));
