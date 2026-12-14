from app.core.config import config


class ThreatScoringEngine:
    """
    Calculate a weighted RDRS threat score from 0 to 100.
    """

    def __init__(self):
        self.weights = config["thresholds"]

    def calculate_score(self, detection_results, process_signals=None):

        if process_signals is None:
            process_signals = {}

        signals = detection_results["signals"]

        rapid_encryption = (
            signals.get("rapid_modification", False)
            and signals.get("extension_changes", False)
        )

        triggered_signals = {
            "rapid_encryption": rapid_encryption,
            "mass_rename": signals.get("mass_rename", False),
            "high_entropy": signals.get("high_entropy", False),
            "cpu_spike": process_signals.get("cpu_spike", False),
            "unknown_program": process_signals.get(
                "unknown_program", False
            )
        }

        score = 0
        triggered_names = []

        for signal_name, triggered in triggered_signals.items():

            if triggered:
                score += self.weights[signal_name]
                triggered_names.append(signal_name)

        score = min(score, 100)

        if score < 40:
            threat_level = "Normal"
        elif score < 70:
            threat_level = "Warning"
        else:
            threat_level = "Critical"

        return {
            "score": score,
            "threat_level": threat_level,
            "triggered_signals": triggered_names,
            "signal_details": triggered_signals
        }

    def display_score(self, results):

        print("\n========== RDRS THREAT ASSESSMENT ==========")

        print(f"Threat Score: {results['score']} / 100")
        print(f"Threat Level: {results['threat_level']}")

        print("\nTRIGGERED SIGNALS")

        if results["triggered_signals"]:
            for signal in results["triggered_signals"]:
                print(
                    f"{signal}: +{self.weights[signal]} points"
                )
        else:
            print("No suspicious signals detected.")

        print("\nALL SIGNALS")

        for signal, triggered in results["signal_details"].items():
            status = "TRIGGERED" if triggered else "NORMAL"
            print(f"{signal}: {status}")

        print("============================================\n")


def run_scoring():

    from app.detectors.detection_engine import DetectionEngine

    detection_engine = DetectionEngine()
    detection_results = detection_engine.analyze()

    scoring_engine = ThreatScoringEngine()
    scoring_results = scoring_engine.calculate_score(
        detection_results
    )

    scoring_engine.display_score(scoring_results)

    return scoring_results


if __name__ == "__main__":
    run_scoring()
