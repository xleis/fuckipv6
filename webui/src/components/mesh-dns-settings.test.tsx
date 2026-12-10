import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useState } from "react";
import type { ConfigurationDocument } from "../../../contracts/typescript/node-contract-v1";
import { MeshDnsSettings } from "./mesh-dns-settings";
import { installTestI18nRuntime, translated } from "../test/runtime";

const network = {
  home: {
    routing: { mesh_dns: { records: [], tls_routes: [], domains: [], resolver: null, tls_port: null } },
  },
} as unknown as ConfigurationDocument["networks"];

function Harness({ onSave }: { onSave: (value: ConfigurationDocument["networks"]) => void }) {
  const [value, setValue] = useState(network);
  return <MeshDnsSettings networks={value} selectedNetwork="home" locale="en" disabled={false} dirty onChange={setValue} onSave={onSave} />;
}

beforeEach(installTestI18nRuntime);
afterEach(cleanup);

describe("MeshDnsSettings", () => {
  it("adds a DNS record and blocks invalid values before saving", () => {
    const onSave = vi.fn();
    render(<Harness onSave={onSave} />);
    fireEvent.click(screen.getByRole("button", { name: translated("mesh_dns.add") }));
    fireEvent.change(screen.getByRole("textbox", { name: `${translated("mesh_dns.host")} 1` }), { target: { value: "bad host" } });
    fireEvent.change(screen.getByRole("textbox", { name: `${translated("mesh_dns.address")} 1` }), { target: { value: "10.73.93.1" } });
    fireEvent.click(screen.getByRole("button", { name: translated("settings.save") }));
    expect(onSave).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(translated("mesh_dns.invalid_record"));
  });

  it("normalizes valid DNS names and validates TLS proxy ports", () => {
    const onSave = vi.fn();
    render(<Harness onSave={onSave} />);
    fireEvent.click(screen.getByRole("button", { name: translated("mesh_dns.add") }));
    fireEvent.change(screen.getByRole("textbox", { name: `${translated("mesh_dns.host")} 1` }), { target: { value: "Mail.Xlei.cc" } });
    fireEvent.change(screen.getByRole("textbox", { name: `${translated("mesh_dns.address")} 1` }), { target: { value: "10.73.93.1" } });
    fireEvent.click(screen.getByRole("button", { name: translated("mesh_dns.add_tls") }));
    fireEvent.change(screen.getByRole("textbox", { name: `${translated("mesh_dns.tls")} ${translated("mesh_dns.host")} 1` }), { target: { value: "mail.xlei.cc" } });
    fireEvent.change(screen.getByRole("spinbutton", { name: translated("mesh_dns.listen") }), { target: { value: "53" } });
    fireEvent.click(screen.getByRole("button", { name: translated("settings.save") }));
    expect(onSave).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent(translated("mesh_dns.invalid_tls"));
    fireEvent.change(screen.getByRole("spinbutton", { name: translated("mesh_dns.listen") }), { target: { value: "8443" } });
    fireEvent.click(screen.getByRole("button", { name: translated("settings.save") }));
    expect(onSave).toHaveBeenCalledOnce();
    expect(onSave.mock.calls[0][0].home.routing?.mesh_dns?.records).toEqual([{ name: "mail.xlei.cc", address: "10.73.93.1" }]);
  });
});
