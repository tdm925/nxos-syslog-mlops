"""Keep-warm ping for the SageMaker Serverless endpoint.

EventBridge Scheduler calls this function every 5 minutes. It sends {"warmup": true}: the model answers at once
without matching anything and without writing a metrics line, so the dashboards and alarms do not see the pings.
A serverless endpoint unloads its container after some idle minutes; the first real request then waits 15-25 s.
"""
import os

import boto3

runtime = boto3.client('sagemaker-runtime')


def handler(event, context):
    resp = runtime.invoke_endpoint(EndpointName=os.environ['ENDPOINT_NAME'],
                                   ContentType='application/json', Body=b'{"warmup": true}')
    return {'status': resp['ResponseMetadata']['HTTPStatusCode'], 'endpoint': os.environ['ENDPOINT_NAME']}
