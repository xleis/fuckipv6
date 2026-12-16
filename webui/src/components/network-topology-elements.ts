import { BaseCombo, BaseNode, ExtensionCategory, register } from "@antv/g6";
import type { BaseComboStyleProps, BaseNodeStyleProps } from "@antv/g6";
import { Circle, Path, Text } from "@antv/g";
import type { Group } from "@antv/g";

export type NetworkMemberArcStyle = {
  d: string;
  stroke: string;
  lineWidth: number;
};

export type NetworkMemberStyleProps = BaseNodeStyleProps & {
  dotFill: string;
  dotStroke: string;
  dotLineWidth: number;
  dotRadius: number;
  hitRadius: number;
  ringStroke: string;
  ringLineWidth: number;
  ringRadius: number;
  trackStroke: string;
  trackLineWidth: number;
  trackRadius: number;
  arcs: NetworkMemberArcStyle[];
  selfStroke: string;
  selfLineWidth: number;
  selfRadius: number;
  nameText: string;
  nameFill: string;
  nameSize: number;
  nameWeight: number;
  nameY: number;
  nameWidth: number;
  fontFamily: string;
};

export type NetworkGroupStyleProps = BaseComboStyleProps & {
  ringStroke: string;
  ringLineWidth: number;
  ringDash: number[];
  ringFill: string;
  ringFillOpacity: number;
  ringRadius: number;
  titleText: string;
  titleFill: string;
  titleSize: number;
  titleWeight: number;
  titleY: number;
  titleWidth: number;
  fontFamily: string;
};

const MAX_ARCS = 4;

export class NetworkMemberElement extends BaseNode<NetworkMemberStyleProps> {
  protected drawKeyShape(
    attributes: Required<NetworkMemberStyleProps>,
    container: Group,
  ) {
    return this.upsert(
      "key",
      Circle,
      {
        cx: 0,
        cy: 0,
        r: attributes.hitRadius,
        fill: "transparent",
        fillOpacity: 0,
        pointerEvents: "all",
        cursor: "pointer",
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkMemberStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    const fontFamily = attributes.fontFamily;
    this.drawKeyShape(attributes, container);

    this.upsert(
      "track",
      Circle,
      {
        cx: 0,
        cy: 0,
        r: attributes.trackRadius,
        fill: "transparent",
        stroke: attributes.trackStroke,
        lineWidth: attributes.trackLineWidth,
        pointerEvents: "none",
      },
      container,
    );

    for (let index = 0; index < MAX_ARCS; index++) {
      const arc = attributes.arcs[index];
      if (!arc) {
        this.upsert(`arc-${index}`, Path, false, container);
        continue;
      }
      this.upsert(
        `arc-${index}`,
        Path,
        {
          d: arc.d,
          fill: "transparent",
          stroke: arc.stroke,
          lineWidth: arc.lineWidth,
          lineCap: "round",
          pointerEvents: "none",
        },
        container,
      );
    }

    this.upsert(
      "ring",
      Circle,
      {
        cx: 0,
        cy: 0,
        r: attributes.ringRadius,
        fill: "transparent",
        stroke: attributes.ringStroke,
        lineWidth: attributes.ringLineWidth,
        pointerEvents: "none",
      },
      container,
    );

    if (attributes.selfStroke) {
      this.upsert(
        "self",
        Circle,
        {
          cx: 0,
          cy: 0,
          r: attributes.selfRadius,
          fill: "transparent",
          stroke: attributes.selfStroke,
          lineWidth: attributes.selfLineWidth,
          pointerEvents: "none",
        },
        container,
      );
    } else {
      this.upsert("self", Circle, false, container);
    }

    this.upsert(
      "dot",
      Circle,
      {
        cx: 0,
        cy: 0,
        r: attributes.dotRadius,
        fill: attributes.dotFill,
        stroke: attributes.dotStroke,
        lineWidth: attributes.dotLineWidth,
        pointerEvents: "none",
      },
      container,
    );

    this.upsert(
      "name",
      Text,
      {
        x: 0,
        y: attributes.nameY,
        text: attributes.nameText,
        fill: attributes.nameFill,
        fontSize: attributes.nameSize,
        fontWeight: attributes.nameWeight,
        fontFamily,
        textAlign: "center",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(40, attributes.nameWidth),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );
  }
}

export class NetworkGroupElement extends BaseCombo<NetworkGroupStyleProps> {
  protected getKeySize(attributes: Required<NetworkGroupStyleProps>) {
    const [width, height] = this.getSize(attributes);
    return [width, height, 0] as [number, number, number];
  }

  protected drawKeyShape(
    attributes: Required<NetworkGroupStyleProps>,
    container: Group,
  ) {
    return this.upsert(
      "key",
      Circle,
      {
        cx: 0,
        cy: 0,
        r: attributes.ringRadius,
        fill: attributes.ringFill,
        fillOpacity: attributes.ringFillOpacity,
        stroke: attributes.ringStroke,
        lineWidth: attributes.ringLineWidth,
        lineDash: attributes.ringDash,
        lineCap: "butt",
        pointerEvents: "stroke",
        cursor: "pointer",
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkGroupStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    this.drawKeyShape(attributes, container);
    this.upsert(
      "title",
      Text,
      {
        x: 0,
        y: attributes.titleY,
        text: attributes.titleText,
        fill: attributes.titleFill,
        fontSize: attributes.titleSize,
        fontWeight: attributes.titleWeight,
        fontFamily: attributes.fontFamily,
        textAlign: "center",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(80, attributes.titleWidth),
        maxLines: 1,
        textOverflow: "ellipsis",
        pointerEvents: "none",
      },
      container,
    );
  }
}

register(ExtensionCategory.NODE, "network-member", NetworkMemberElement);
register(ExtensionCategory.COMBO, "network-group", NetworkGroupElement);
