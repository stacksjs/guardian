import { Action } from '@stacksjs/actions/runtime'
import { response } from '@stacksjs/router'
import { cveExposuresToCycloneDxVex } from '../../../packages/core/src/export'
import { listCveExposures } from '../../Guardian/operator/cves'
import { queryParam } from '../../Guardian/route-params'

export default new Action({
  name: 'ListCvesAction',
  description: 'GET /cves',
  method: 'GET',

  handle(request) {
    const data = listCveExposures({
      kevOnly: queryParam(request, 'kev') === 'true',
      cveId: queryParam(request, 'cve'),
      ecosystem: queryParam(request, 'ecosystem'),
    })

    if (queryParam(request, 'format') === 'cyclonedx') {
      const flat = data.items.flatMap(exp =>
        exp.hosts.map(h => ({
          cveId: exp.cveId,
          ecosystem: exp.ecosystem,
          package: exp.package,
          installedVersion: h.installedVersion,
          fixedVersion: exp.fixedVersion,
          severity: exp.severity,
          cvss: exp.cvss,
          kev: exp.kev,
          hostName: h.hostName,
        })),
      )
      return response.json(cveExposuresToCycloneDxVex(flat), {
        pretty: true,
        headers: {
          'Content-Type': 'application/vnd.cyclonedx+json; charset=utf-8',
          'Content-Disposition': 'attachment; filename="guardian-vex.cdx.json"',
        },
      })
    }

    return response.json(data)
  },
})
