interface Props {
  severity: "Low" | "Medium" | "High" | "Critical" | "Info";
}

const bgMap: Record<Props["severity"], string> = {
  Low: "bg-severity-Low/20 text-severity-Low",
  Medium: "bg-severity-Medium/20 text-severity-Medium",
  High: "bg-severity-High/20 text-severity-High",
  Critical: "bg-severity-Critical/20 text-severity-Critical",
  Info: "bg-severity-Info/20 text-severity-Info",
};

export function SeverityBadge({ severity }: Props) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${bgMap[severity]}`}>
      {severity}
    </span>
  );
}

