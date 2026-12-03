export type Party = "first_party" | "third_party";

export interface ResourceObservation {
  url: string;
  origin: string;
  party: Party;
}

export interface InspectionCounts {
  firstPartyResources: number;
  thirdPartyResources: number;
  omittedResources: number;
}

export interface InspectionPage {
  url: string;
  title: string;
  origin: string;
}

export interface InspectionReport {
  kind: "browser_observed_metadata";
  disclaimer: string;
  inspectedAt: string;
  page: InspectionPage;
  counts: InspectionCounts;
  thirdPartyOrigins: string[];
  resources: ResourceObservation[];
}

export interface InspectionSuccess {
  ok: true;
  report: InspectionReport;
}

export interface InspectionProblem {
  ok: false;
  code: "unsupported_page" | "inspection_error";
  message: string;
}

export type InspectionResult = InspectionSuccess | InspectionProblem;

export interface PageProbeResult {
  pageUrl: string;
  pageTitle: string;
  pageOrigin: string;
  resourceUrls: string[];
}
