import boto3
from botocore.exceptions import ClientError
from collectors.base import BaseCollector


class AWSAICollector(BaseCollector):
    def __init__(self, session: boto3.Session):
        super().__init__()
        self.session = session
        self.category = "ai"

    def collect(self) -> dict:
        bedrock = self.session.client("bedrock")

        try:
            self.results["bedrock_invocation_logging"] = (
                bedrock.get_model_invocation_logging_configuration().get("loggingConfig"))
        except ClientError as e:
            self.errors.append({"action": "get_model_invocation_logging_configuration",
                                "error": str(e)})

        try:
            self.results["bedrock_guardrails"] = bedrock.list_guardrails().get("guardrails", [])
        except ClientError as e:
            self.errors.append({"action": "list_guardrails", "error": str(e)})

        try:
            models = bedrock.list_custom_models().get("modelSummaries", [])
            for model in models:
                arn = model.get("modelArn")
                if not arn:
                    continue
                try:
                    detail = bedrock.get_custom_model(modelIdentifier=arn)
                    model["modelKmsKeyArn"] = detail.get("modelKmsKeyArn")
                except ClientError:
                    model["modelKmsKeyArn"] = None
            self.results["bedrock_custom_models"] = models
        except ClientError as e:
            self.errors.append({"action": "list_custom_models", "error": str(e)})

        return self.results
