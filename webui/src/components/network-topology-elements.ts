import { BaseCombo, BaseNode, ExtensionCategory, register } from "@antv/g6";
import type { BaseComboStyleProps, BaseNodeStyleProps } from "@antv/g6";
import { Circle, Image, Path, Rect, Text } from "@antv/g";
import type { Group } from "@antv/g";

export type NetworkMemberSegmentStyle = {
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
  ringRadius: number;
  ringStroke: string;
  ringLineWidth: number;
  segments: NetworkMemberSegmentStyle[];
  nameText: string;
  nameFill: string;
  nameSize: number;
  nameWeight: number;
  nameY: number;
  nameWidth: number;
  fontFamily: string;
  avatarImage: string;
  avatarEmoji: string;
};

export type NetworkGroupStyleProps = BaseComboStyleProps & {
  boxStroke: string;
  boxLineWidth: number;
  boxDash: number[];
  boxFill: string;
  boxFillOpacity: number;
  titleText: string;
  titleFill: string;
  titleSize: number;
  titleWeight: number;
  fontFamily: string;
};

const MAX_SEGMENTS = 4;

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
        cursor: "grab",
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

    const segments = attributes.segments ?? [];
    const single = segments.length <= 1 ? segments[0] : undefined;
    if (single) {
      this.upsert(
        "ring",
        Circle,
        {
          cx: 0,
          cy: 0,
          r: attributes.ringRadius,
          fill: "transparent",
          stroke: single.stroke,
          lineWidth: single.lineWidth,
          pointerEvents: "none",
        },
        container,
      );
    } else if (segments.length === 0) {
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
    } else {
      this.upsert("ring", Circle, false, container);
    }

    for (let index = 0; index < MAX_SEGMENTS; index++) {
      const segment = segments.length > 1 ? segments[index] : undefined;
      if (!segment) {
        this.upsert(`segment-${index}`, Path, false, container);
        continue;
      }
      this.upsert(
        `segment-${index}`,
        Path,
        {
          d: segment.d,
          fill: "transparent",
          stroke: segment.stroke,
          lineWidth: segment.lineWidth,
          lineCap: "butt",
          pointerEvents: "none",
        },
        container,
      );
    }

    if (attributes.avatarImage || attributes.avatarEmoji) {
      this.upsert("dot", Circle, false, container);
      if (attributes.avatarImage) {
        this.upsert("avatar-emoji", Text, false, container);
        const clip = this.upsert(
          "avatar-clip",
          Circle,
          {
            cx: 0,
            cy: 0,
            r: attributes.dotRadius,
            fill: "transparent",
            pointerEvents: "none",
          },
          container,
        );
        this.upsert(
          "avatar-image",
          Image,
          {
            x: -attributes.dotRadius,
            y: -attributes.dotRadius,
            width: attributes.dotRadius * 2,
            height: attributes.dotRadius * 2,
            src: attributes.avatarImage,
            clipPath: clip ?? null,
            pointerEvents: "none",
          },
          container,
        );
      } else {
        this.upsert("avatar-image", Image, false, container);
        this.upsert("avatar-clip", Circle, false, container);
        this.upsert(
          "avatar-emoji",
          Text,
          {
            x: 0,
            y: 0,
            text: attributes.avatarEmoji,
            fontSize: attributes.dotRadius * 2,
            fontFamily,
            textAlign: "center",
            textBaseline: "middle",
            pointerEvents: "none",
          },
          container,
        );
      }
      this.upsert(
        "avatar-outline",
        Circle,
        {
          cx: 0,
          cy: 0,
          r: attributes.dotRadius,
          fill: "transparent",
          stroke: attributes.dotStroke,
          lineWidth: attributes.dotLineWidth,
          pointerEvents: "none",
        },
        container,
      );
    } else {
      this.upsert("avatar-image", Image, false, container);
      this.upsert("avatar-emoji", Text, false, container);
      this.upsert("avatar-clip", Circle, false, container);
      this.upsert("avatar-outline", Circle, false, container);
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
    }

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
  protected drawKeyShape(
    attributes: Required<NetworkGroupStyleProps>,
    container: Group,
  ) {
    const [width, height] = this.getKeySize(attributes);
    return this.upsert(
      "key",
      Rect,
      {
        x: -width / 2,
        y: -height / 2,
        width,
        height,
        radius: 0,
        fill: attributes.boxFill,
        fillOpacity: attributes.boxFillOpacity,
        stroke: attributes.boxStroke,
        lineWidth: attributes.boxLineWidth,
        lineDash: attributes.boxDash,
        lineCap: "butt",
        pointerEvents: "all",
        cursor: "grab",
      },
      container,
    );
  }

  render(
    attributes: Required<NetworkGroupStyleProps> = this.parsedAttributes,
    container: Group = this,
  ) {
    const [width, height] = this.getKeySize(attributes);
    this.drawKeyShape(attributes, container);
    this.upsert(
      "title",
      Text,
      {
        x: -width / 2 + 14,
        y: -height / 2 + 22,
        text: attributes.titleText,
        fill: attributes.titleFill,
        fontSize: attributes.titleSize,
        fontWeight: attributes.titleWeight,
        fontFamily: attributes.fontFamily,
        textAlign: "left",
        textBaseline: "middle",
        wordWrap: true,
        wordWrapWidth: Math.max(80, width - 28),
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
