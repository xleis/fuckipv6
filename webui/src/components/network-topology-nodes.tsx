import { memo } from "react";
import { Handle, Position, type Node, type NodeProps } from "@xyflow/react";
import { ChevronRight } from "lucide-react";
import type {
  NetworkGroupNodeData,
  NetworkMemberNodeData,
} from "../network-topology-model";

export const NetworkMemberNode = memo(function NetworkMemberNode({
  data,
}: NodeProps<Node<NetworkMemberNodeData, "member">>) {
  return (
    <div
      className={`topo-member-node health-${data.health}${data.isSelf ? " is-self" : ""}`}
      title={data.fullName}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="topo-handle"
        isConnectable={false}
      />
      <div className="topo-member-head">
        <span
          className={`topo-health-dot ${data.health}`}
          aria-hidden="true"
        />
        <strong>{data.name}</strong>
        {data.isSelf ? <em>{data.selfLabel}</em> : null}
      </div>
      <div className="topo-member-meta">
        <span>{data.roleLabel}</span>
        <span className="topo-member-sep" aria-hidden="true">
          ·
        </span>
        <span>{data.presenceLabel}</span>
      </div>
      <Handle
        type="source"
        position={Position.Right}
        className="topo-handle"
        isConnectable={false}
      />
    </div>
  );
});

export const NetworkGroupNode = memo(function NetworkGroupNode({
  data,
}: NodeProps<Node<NetworkGroupNodeData, "group">>) {
  return (
    <div className="topo-group-node">
      <header className="topo-group-head">
        <span className="topo-group-name" title={data.name}>
          {data.name}
        </span>
        <span className="topo-group-count">{data.memberCountLabel}</span>
        {data.onOpen ? (
          <button
            type="button"
            className="topo-group-open"
            aria-label={data.openLabel}
            title={data.openLabel}
            onClick={(event) => {
              event.stopPropagation();
              data.onOpen?.();
            }}
          >
            <ChevronRight size={15} aria-hidden="true" />
          </button>
        ) : null}
      </header>
      {data.emptyLabel ? (
        <p className="topo-group-empty">{data.emptyLabel}</p>
      ) : null}
    </div>
  );
});

export const networkTopologyNodeTypes = {
  group: NetworkGroupNode,
  member: NetworkMemberNode,
};
