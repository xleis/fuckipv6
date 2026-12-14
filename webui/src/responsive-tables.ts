// 窄屏下表格以卡片行呈现时需要列名。表头由各页面自行渲染，这里统一把表头文字
// 同步到每个单元格的 data-label，页面无需逐列手写，后续新增的表格也自动生效。
function labelTable(table: HTMLTableElement) {
  const headerRow = table.querySelector(":scope > thead > tr:last-child");
  if (!headerRow) return;
  const labels: string[] = [];
  let column = 0;
  for (const cell of headerRow.children) {
    const span = (cell as HTMLTableCellElement).colSpan || 1;
    const text = (cell.textContent ?? "").replace(/\s+/g, " ").trim();
    for (let offset = 0; offset < span; offset++) {
      labels[column++] = span === 1 ? text : "";
    }
  }
  for (const row of table.querySelectorAll(":scope > tbody > tr")) {
    let index = 0;
    for (const cell of row.children) {
      const span = (cell as HTMLTableCellElement).colSpan || 1;
      const label = span === 1 ? labels[index] : "";
      if (cell instanceof HTMLElement) {
        if (label) {
          if (cell.dataset.label !== label) cell.dataset.label = label;
        } else if (cell.dataset.label) {
          delete cell.dataset.label;
        }
      }
      index += span;
    }
  }
}

export function installResponsiveTableLabels() {
  let scheduled = false;
  const pending = new Set<HTMLTableElement>();
  const collect = (node: Node) => {
    const element = node instanceof Element ? node : node.parentElement;
    if (!element) return;
    const owner = element.closest("table");
    if (owner instanceof HTMLTableElement) pending.add(owner);
    if (node instanceof Element) {
      for (const table of node.querySelectorAll("table")) pending.add(table);
    }
  };
  const flush = () => {
    scheduled = false;
    for (const table of pending) labelTable(table);
    pending.clear();
  };
  const observer = new MutationObserver((records) => {
    for (const record of records) {
      collect(record.target);
      for (const node of record.addedNodes) collect(node);
    }
    if (pending.size > 0 && !scheduled) {
      scheduled = true;
      requestAnimationFrame(flush);
    }
  });
  observer.observe(document.body, {
    childList: true,
    subtree: true,
    characterData: true,
  });
}
